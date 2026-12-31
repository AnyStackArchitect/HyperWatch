// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import http from 'node:http';
import {handlers} from './helpers/remediation-client.mjs';
import {createCollectorVault} from '../src/collector-vault.mjs';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-remediation-vault-'));
process.env.HYPERWATCH_DATA_DIR=path.join(dir,'data');
process.env.HYPERWATCH_COLLECTOR_MODE='mock';
process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE='true';
process.env.HYPERWATCH_MONITORING_CAPABILITIES='cluster,standalone';
const root=path.join(dir,'vault');fs.mkdirSync(path.join(root,'secrets'),{recursive:true});fs.writeFileSync(path.join(root,'vault.key'),crypto.randomBytes(32));
const vault=createCollectorVault({root});
const hook=registerHooks({resolve(specifier,context,next){
  if(specifier==='./collector-service-client.mjs')return {url:new URL('./helpers/remediation-client.mjs',import.meta.url).href,shortCircuit:true};
  return next(specifier,context);
}});
const store=await import('../src/db.mjs');
const {createApi}=await import('../src/routes.mjs');
const runtime=await import('../src/runtime.mjs');
const {reconcileVaultReservations}=await import('../src/vault-reconciliation.mjs');
hook.deregister();
const api=createApi('1.3.0');
const server=http.createServer((req,res)=>{
  req.hyperwatchUser={name:'TEST\\admin',role:'Admin',capabilities:{admin:true}};
  api(req,res,new URL(req.url,'http://localhost')).then(handled=>{if(handled===false){res.writeHead(404);res.end();}});
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const base='http://127.0.0.1:'+server.address().port;
after(async()=>{await new Promise(resolve=>server.close(resolve));store.db.close();fs.rmSync(dir,{recursive:true,force:true});});
const request=(url,method='GET',body)=>fetch(base+url,{method,headers:{'content-type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});
const deferred=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
const proof={ok:true,stableIdentity:'11111111-2222-3333-4444-555555555555'};
const auth={authenticationMode:'stored',credentialUsername:'HOST\\monitor',password:'fixture-secret'};
const defaults=()=>{
  handlers.testStoredTarget=async()=>proof;
  handlers.testTarget=async()=>proof;
  handlers.storeTargetCredential=async binding=>vault.create(binding);
  handlers.deleteTargetCredential=async binding=>{vault.remove(binding);return {ok:true};};
};
let serial=0;
const add=()=>{
  const id='vault-race-'+(++serial),endpoint=id+'.invalid';
  const binding={targetId:id,endpoint,username:auth.credentialUsername,password:auth.password};
  const created=vault.create(binding);
  store.insertTarget({id,name:id,endpoint,targetType:'standalone',stableIdentity:proof.stableIdentity+'-'+serial,
    enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString(),authenticationMode:'stored',
    credentialUsername:auth.credentialUsername,credentialSecretRef:created.secretRef});
  // Each target has its own stable identity, and proof must match it.
  handlers.testStoredTarget=async()=>({ok:true,stableIdentity:store.getCluster(id).stableIdentity});
  return store.getCluster(id);
};
const absent=ref=>!fs.existsSync(path.join(root,'secrets',ref+'.json'));

test('deletion holds lock across vault await and refuses rotation, connection edits, duplicate deletion and permission proof',async()=>{
  defaults();const t=add(),entered=deferred(),gate=deferred();
  const realDelete=handlers.deleteTargetCredential;
  handlers.deleteTargetCredential=async binding=>{entered.resolve();await gate.promise;return realDelete(binding);};
  const deletion=request('/api/targets/'+t.id,'DELETE');await entered.promise;
  for(const [url,method,body] of [
    ['/api/targets/'+t.id+'/auth','PUT',auth],
    ['/api/targets/'+t.id,'PUT',{name:'conflicting-name'}],
    ['/api/targets/'+t.id,'DELETE'],
    ['/api/targets/'+t.id+'/test','POST',{}]
  ])assert.equal((await request(url,method,body)).status,409,url);
  assert.ok(store.getCluster(t.id));assert.equal(absent(t.credentialSecretRef),false);
  gate.resolve();assert.equal((await deletion).status,204);
  assert.equal(store.getCluster(t.id),undefined);assert.equal(absent(t.credentialSecretRef),true);
});

for(const stage of ['proof','store','retire'])test(`rotation holds lock through ${stage}, deletion retries only after complete cleanup`,async()=>{
  defaults();const t=add(),gate=deferred(),entered=deferred();
  const name=stage==='proof'?'testStoredTarget':stage==='store'?'storeTargetCredential':'deleteTargetCredential';
  const actual=handlers[name];handlers[name]=async(...args)=>{entered.resolve();await gate.promise;return actual(...args);};
  const rotation=request('/api/targets/'+t.id+'/auth','PUT',auth);await entered.promise;
  assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,409);
  assert.equal((await request('/api/targets/'+t.id,'PUT',{enabled:false})).status,409);
  gate.resolve();assert.equal((await rotation).status,200);
  const current=store.getCluster(t.id);assert.notEqual(current.credentialSecretRef,t.credentialSecretRef);
  assert.equal(absent(t.credentialSecretRef),true);assert.equal(absent(current.credentialSecretRef),false);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
  assert.equal(absent(current.credentialSecretRef),true);
});

test('a host with a stored credential is told what to do before it can become a cluster',async()=>{
  defaults();const t=add();let checks=0;
  const identity='99999999-8888-7777-6666-555555555555';
  handlers.testCluster=async()=>{checks++;return {ok:true,clusterIdentity:identity,clusterIdentityConsistent:true,hostStableIdentities:[t.stableIdentity]};};
  const change=()=>request('/api/targets/'+t.id+'/transition','POST',{targetType:'cluster',endpoint:'cluster.invalid'});
  const refused=await change();assert.equal(refused.status,409);
  assert.match((await refused.json()).error,/cannot use a stored Windows credential\. Set the authentication of this host to the primary collection identity first/);
  assert.equal(checks,0);
  const same=store.getCluster(t.id);
  assert.deepEqual([same.targetType,same.authenticationMode,same.credentialSecretRef],['standalone','stored',t.credentialSecretRef]);
  // After the step in the message the same change goes through.
  handlers.testTarget=async()=>({ok:true,stableIdentity:t.stableIdentity});
  assert.equal((await request('/api/targets/'+t.id+'/auth','PUT',{authenticationMode:'integrated'})).status,200);
  assert.equal(absent(t.credentialSecretRef),true);
  assert.equal((await change()).status,200);
  assert.deepEqual([store.getCluster(t.id).targetType,store.getCluster(t.id).stableIdentity],['cluster',identity]);
  store.deleteCluster(t.id);
});

test('vault delete failure preserves target, releases lock, and permits safe retry',async()=>{
  defaults();const t=add();handlers.deleteTargetCredential=async()=>{throw new Error('vault unavailable');};
  assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,502);
  assert.equal(store.getCluster(t.id).credentialSecretRef,t.credentialSecretRef);assert.equal(absent(t.credentialSecretRef),false);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});

test('vault absence is retryable after restart but invalid layout or binding never becomes deletion success',()=>{
  defaults();const t=add();
  const binding={secretRef:t.credentialSecretRef,targetId:t.id,endpoint:t.endpoint,username:t.credentialUsername};
  assert.throws(()=>vault.remove({...binding,targetId:'wrong-target'}),/different target/);
  assert.equal(absent(t.credentialSecretRef),false);vault.remove(binding);
  const restarted=createCollectorVault({root});assert.equal(restarted.remove(binding).alreadyAbsent,true);
  assert.throws(()=>restarted.remove({...binding,secretRef:'../bad'}),/reference is invalid/);
  assert.throws(()=>restarted.remove({...binding,username:''}),/username is invalid/);
  const key=fs.readFileSync(path.join(root,'vault.key'));fs.writeFileSync(path.join(root,'vault.key'),Buffer.alloc(1));
  try{assert.throws(()=>restarted.remove(binding),/key length is invalid/);}
  finally{fs.writeFileSync(path.join(root,'vault.key'),key);}
  store.deleteCluster(t.id);
});

for(const stage of ['cleanup-state','delete-proof','threshold-read','database-delete'])test(`SQLite ${stage} failure after secret removal preserves durable failure evidence and releases lock`,async()=>{
  defaults();const t=add();const prepare=store.db.prepare.bind(store.db);let fired=false;
  store.db.prepare=sql=>{
    const statement=prepare(sql);
    const fail=key=>!fired && ((stage==='cleanup-state'&&key==='collector-vault-cleanup') ||
      (stage==='delete-proof'&&key==='collector-vault-delete-proof:'+t.id) ||
      (stage==='threshold-read'&&key==='thresholds'));
    if(stage==='database-delete'&&!fired&&sql==='DELETE FROM clusters WHERE id=?'){fired=true;throw new Error('injected DB delete fault');}
    if(sql.startsWith('INSERT INTO settings')){
      const run=statement.run.bind(statement);statement.run=(...args)=>{if(fail(args[0])){fired=true;throw new Error('injected DB write fault');}return run(...args);};
    }
    if(sql.startsWith('SELECT value_json FROM settings')){
      const get=statement.get.bind(statement);statement.get=(...args)=>{if(fail(args[0])){fired=true;throw new Error('injected DB read fault');}return get(...args);};
    }
    return statement;
  };
  try{assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,500);}
  finally{store.db.prepare=prepare;}
  assert.equal(fired,true,stage);assert.ok(store.getCluster(t.id));assert.equal(absent(t.credentialSecretRef),true);
  const state=store.getSetting('collector-vault-cleanup',{});
  assert.ok(state.failures.some(f=>f.targetId===t.id&&f.operation==='target-delete-db-after-vault-delete'),stage);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});

test('rotation DB failure compensates new secret, failed compensation remains recorded, retirement failure is honest 202',async()=>{
  defaults();const t=add();let created;
  handlers.storeTargetCredential=async binding=>{created=vault.create(binding);return created;};
  const prepare=store.db.prepare.bind(store.db);
  store.db.prepare=sql=>{if(sql.startsWith('UPDATE clusters SET name='))throw new Error('injected rotation commit fault');return prepare(sql);};
  try{assert.equal((await request('/api/targets/'+t.id+'/auth','PUT',auth)).status,500);}
  finally{store.db.prepare=prepare;}
  assert.equal(absent(created.secretRef),true);assert.equal(store.getCluster(t.id).credentialSecretRef,t.credentialSecretRef);
  handlers.deleteTargetCredential=async()=>{throw new Error('compensation failed');};
  store.db.prepare=sql=>{if(sql.startsWith('UPDATE clusters SET name='))throw new Error('injected rotation commit fault');return prepare(sql);};
  try{assert.equal((await request('/api/targets/'+t.id+'/auth','PUT',auth)).status,500);}
  finally{store.db.prepare=prepare;}
  assert.equal(absent(created.secretRef),false);
  assert.ok(store.getSetting('collector-vault-cleanup',{}).failures.some(f=>f.secretRef===created.secretRef&&f.operation==='target-auth-db-compensation'));
  vault.remove({secretRef:created.secretRef,targetId:t.id,endpoint:t.endpoint,username:t.credentialUsername});
  const response=await request('/api/targets/'+t.id+'/auth','PUT',auth);assert.equal(response.status,202);
  assert.equal((await response.json()).cleanup.pending,true);
  assert.equal(absent(t.credentialSecretRef),false);defaults();
  assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
  vault.remove({secretRef:t.credentialSecretRef,targetId:t.id,endpoint:t.endpoint,username:t.credentialUsername});
});

test('slow credential proof reserves its scheduled polling while other targets continue and resumes after commit',async()=>{
  defaults();const t=add(),other=add(),gate=deferred(),entered=deferred();
  const collected=[];
  handlers.testStoredTarget=async()=>{entered.resolve();await gate.promise;return {ok:true,stableIdentity:t.stableIdentity};};
  handlers.collectTarget=async captured=>{collected.push(captured.id);return {clusterId:captured.id,clusterName:captured.name,
    targetType:'standalone',stableIdentity:captured.stableIdentity,collectedAt:new Date().toISOString(),nodes:[],vms:[],alerts:[],health:{score:100},
    collection:{configurationRevision:captured.configurationRevision}};};
  const rotation=request('/api/targets/'+t.id+'/auth','PUT',auth);
  await entered.promise;
  try{
    await runtime.runCollectorSweep();
    assert.equal(collected.includes(t.id),false,'automatic polling must not race a held authentication proof');
    assert.ok(collected.includes(other.id),'another target must keep collecting');
    gate.resolve();const response=await rotation;
    assert.equal(response.status,200);
    assert.equal((await response.json()).target.stableIdentity,t.stableIdentity);
    await runtime.runCollectorSweep();assert.ok(collected.includes(t.id),'scheduled polling must resume after commit');
  }finally{
    gate.resolve();await rotation;defaults();
    await request('/api/targets/'+t.id,'DELETE');await request('/api/targets/'+other.id,'DELETE');
  }
});

test('failed credential proof releases its scheduled polling reservation without changing credentials',async()=>{
  defaults();const t=add(),gate=deferred(),entered=deferred();let collected=false;
  handlers.testStoredTarget=async()=>{entered.resolve();await gate.promise;return {ok:false,stableIdentity:t.stableIdentity};};
  handlers.collectTarget=async captured=>{if(captured.id===t.id)collected=true;return {clusterId:captured.id,clusterName:captured.name,
    targetType:'standalone',stableIdentity:captured.stableIdentity,collectedAt:new Date().toISOString(),nodes:[],vms:[],alerts:[],health:{score:100},
    collection:{configurationRevision:captured.configurationRevision}};};
  const rotation=request('/api/targets/'+t.id+'/auth','PUT',auth);await entered.promise;
  try{
    await runtime.runCollectorSweep();assert.equal(collected,false);
    gate.resolve();assert.equal((await rotation).status,409);
    assert.equal(store.getCluster(t.id).credentialSecretRef,t.credentialSecretRef);
    await runtime.runCollectorSweep();assert.equal(collected,true);
  }finally{gate.resolve();await rotation;defaults();await request('/api/targets/'+t.id,'DELETE');}
});

test('credential rotation refuses a poll that starts during proof and compensates the reserved secret',async()=>{
  defaults();const t=add(),proofGate=deferred(),proofEntered=deferred(),pollGate=deferred(),pollEntered=deferred();
  handlers.testStoredTarget=async()=>{proofEntered.resolve();await proofGate.promise;return {ok:true,stableIdentity:t.stableIdentity};};
  let reserved;
  handlers.storeTargetCredential=async binding=>{reserved=vault.create(binding);return reserved;};
  handlers.collectTarget=async captured=>{pollEntered.resolve();await pollGate.promise;return {clusterId:captured.id,clusterName:captured.name,
    targetType:'standalone',stableIdentity:captured.stableIdentity,collectedAt:new Date().toISOString(),nodes:[],vms:[],alerts:[],health:{score:100},
    collection:{configurationRevision:captured.configurationRevision}};};
  const rotation=request('/api/targets/'+t.id+'/auth','PUT',auth);await proofEntered.promise;
  const poll=runtime.pollOne(t);await pollEntered.promise;proofGate.resolve();
  assert.equal((await rotation).status,409);
  assert.equal(store.getCluster(t.id).configurationRevision,t.configurationRevision);
  assert.equal(store.getCluster(t.id).credentialSecretRef,t.credentialSecretRef);
  assert.equal(absent(reserved.secretRef),true);
  pollGate.resolve();const snapshot=await poll;
  assert.equal(snapshot.collection.configurationRevision,t.configurationRevision);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});

test('standalone permission testing cannot persist a successful proof for a different host UUID',async()=>{
  defaults();const t=add();
  handlers.testConfiguredTarget=async()=>({ok:true,stableIdentity:'different-host',diagnostics:{ok:true,stableIdentity:'different-host',checks:[],checkedAt:new Date().toISOString()}});
  assert.equal((await request('/api/targets/'+t.id+'/test','POST',{})).status,409);
  assert.equal(store.getCluster(t.id).lastDiagnostics,null);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});

test('standalone transport failure keeps its diagnostic without claiming an identity change and permits retry',async()=>{
  defaults();const t=add();
  const previous={ok:true,stableIdentity:t.stableIdentity,checks:[],checkedAt:'2026-11-19T18:34:35Z'};
  store.saveClusterDiagnostics(t.id,previous,previous.checkedAt);
  const failed={ok:false,stableIdentity:null,diagnostics:{ok:false,stableIdentity:null,
    checks:[{id:'transport',status:'failed',detail:'WinRM HTTPS endpoint is unavailable'}],checkedAt:'2026-11-19T21:57:00Z'}};
  handlers.testConfiguredTarget=async()=>failed;
  const response=await request('/api/targets/'+t.id+'/test','POST',{});
  assert.equal(response.status,200);assert.deepEqual(await response.json(),failed);
  assert.deepEqual(store.getCluster(t.id).lastDiagnostics,previous);
  assert.equal(store.getCluster(t.id).stableIdentity,t.stableIdentity);
  const recovered={ok:true,stableIdentity:t.stableIdentity,
    diagnostics:{ok:true,stableIdentity:t.stableIdentity,checks:[],checkedAt:'2026-11-19T21:58:00Z'}};
  handlers.testConfiguredTarget=async()=>recovered;
  assert.equal((await request('/api/targets/'+t.id+'/test','POST',{})).status,200);
  assert.deepEqual(store.getCluster(t.id).lastDiagnostics,recovered.diagnostics);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});

test('standalone permission tests still reject a successful response with no host identity',async()=>{
  defaults();const t=add();
  handlers.testConfiguredTarget=async()=>({ok:true,stableIdentity:null,diagnostics:{ok:true,checks:[]}});
  assert.equal((await request('/api/targets/'+t.id+'/test','POST',{})).status,409);
  assert.equal(store.getCluster(t.id).lastDiagnostics,null);
  defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});

for(const operation of ['create','rotate'])test(`lost vault commit reply remains durably tracked during target ${operation}`,async()=>{
  defaults();const t=operation==='rotate'?add():null;
  if(!t)handlers.testStoredTarget=async()=>({ok:true,stableIdentity:'lost-create-identity'});
  let created;
  handlers.storeTargetCredential=async binding=>{
    const pending=store.getSetting('collector-vault-cleanup',{}).failures.find(f=>f.secretRef===binding.secretRef);
    assert.ok(pending,'reservation must precede service mutation');
    assert.equal(pending.endpoint,binding.endpoint);assert.equal(pending.username,binding.username);
    created=vault.create(binding);throw new Error('reply lost after vault commit');
  };
  const endpoint='lost-create.invalid';
  const response=operation==='rotate'
    ? await request('/api/targets/'+t.id+'/auth','PUT',auth)
    : await request('/api/targets','POST',{...auth,name:'Lost creation',endpoint,targetType:'standalone',enabled:true,pollIntervalSeconds:60});
  assert.equal(response.status,502);
  const cleanup=store.getSetting('collector-vault-cleanup',{});
  const failure=cleanup.failures.find(f=>f.secretRef===created.secretRef);
  assert.equal(failure.operation,'target-store-outcome-unknown');
  assert.equal(cleanup.ok,false);assert.equal(absent(created.secretRef),false);
  assert.ok(!JSON.stringify(cleanup).includes(auth.password));
  if(t)assert.equal(store.getCluster(t.id).credentialSecretRef,t.credentialSecretRef);
  else assert.equal(store.getTargetByEndpoint(endpoint),undefined);
  handlers.getCollectorVaultStatus=async()=>vault.status();
  defaults();
  const pending=await reconcileVaultReservations({now:Date.now()});assert.equal(pending.resolved,0);
  const reconciled=await reconcileVaultReservations({now:Date.now()+636000});
  assert.ok(reconciled.resolved>0);assert.equal(absent(created.secretRef),true);
  assert.ok(!store.vaultCleanupState().failures.some(f=>f.secretRef===created.secretRef));
  if(t){defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);}
});

for(const operation of ['create','rotate'])for(const fault of ['read','write'])test(`reservation ${fault} fault rolls back ${operation} instead of stranding committed credentials`,async()=>{
  defaults();const t=operation==='rotate'?add():null;
  if(!t)handlers.testStoredTarget=async()=>({ok:true,stableIdentity:'atomic-'+fault});
  let created,inject=false,fired=false;
  handlers.storeTargetCredential=async binding=>{created=vault.create(binding);inject=true;return created;};
  const prepare=store.db.prepare.bind(store.db);
  store.db.prepare=sql=>{
    const statement=prepare(sql);
    const method=fault==='read'&&sql.startsWith('SELECT value_json FROM settings')?'get':fault==='write'&&sql.startsWith('INSERT INTO settings')?'run':null;
    if(method){const original=statement[method].bind(statement);statement[method]=(...args)=>{
      if(inject&&!fired&&args[0]==='collector-vault-cleanup'){fired=true;throw new Error('injected reservation fault');}return original(...args);};}
    return statement;
  };
  const endpoint='atomic-'+fault+'.invalid';
  try{
    const response=operation==='rotate'?await request('/api/targets/'+t.id+'/auth','PUT',auth)
      :await request('/api/targets','POST',{...auth,name:'Atomic',endpoint,targetType:'standalone',enabled:true,pollIntervalSeconds:60});
    assert.equal(response.status,500);assert.equal(fired,true);
  }finally{store.db.prepare=prepare;}
  assert.equal(absent(created.secretRef),true);
  if(t){assert.equal(store.getCluster(t.id).credentialSecretRef,t.credentialSecretRef);assert.equal(absent(t.credentialSecretRef),false);
    defaults();assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);}
  else assert.equal(store.getTargetByEndpoint(endpoint),undefined);
});

test('reconciliation retains referenced credentials and refuses mismatched bindings',async()=>{
  defaults();const t=add();handlers.getCollectorVaultStatus=async()=>vault.status();
  store.recordVaultCleanupFailure({operation:'target-store-outcome-unknown',targetId:t.id,secretRef:t.credentialSecretRef,endpoint:t.endpoint,username:t.credentialUsername,reconcileAfter:new Date(0).toISOString()});
  const before=vault.status().secretCount;
  await reconcileVaultReservations();assert.equal(vault.status().secretCount,before);
  assert.ok(!store.vaultCleanupState().failures.some(f=>f.secretRef===t.credentialSecretRef));
  const orphan=vault.create({targetId:'actual',endpoint:'actual.invalid',username:'HOST\\real',password:'fixture'});
  store.recordVaultCleanupFailure({operation:'target-store-outcome-unknown',targetId:'wrong',secretRef:orphan.secretRef,reconcileAfter:new Date(0).toISOString()});
  await reconcileVaultReservations();assert.equal(absent(orphan.secretRef),false);
  assert.ok(store.vaultCleanupState().failures.some(f=>f.secretRef===orphan.secretRef));
  vault.remove({...orphan});store.clearVaultCleanupFailure(orphan.secretRef);
  assert.equal((await request('/api/targets/'+t.id,'DELETE')).status,204);
});
