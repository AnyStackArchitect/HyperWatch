// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {handlers} from './helpers/security-identity.mjs';

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-security-identity-'));
process.env.HYPERWATCH_DATA_DIR=dir;
process.env.HYPERWATCH_COLLECTOR_MODE='mock';
process.env.HYPERWATCH_CORE_SERVICE='true';
process.env.HYPERWATCH_MONITORING_CAPABILITIES='cluster,standalone';
const hook=registerHooks({resolve(specifier,context,next){
  if(specifier==='./collection-identity.mjs')return {url:new URL('./helpers/security-identity.mjs',import.meta.url).href,shortCircuit:true};
  return next(specifier,context);
}});
const {createApi}=await import('../src/routes.mjs');
const runtime=await import('../src/runtime.mjs');
const store=await import('../src/db.mjs');
const {db}=store;
hook.deregister();
const api=createApi('1.3.0');
const server=http.createServer((req,res)=>{
  req.hyperwatchUser={name:'TEST\\admin',role:'Admin',capabilities:{admin:true}};
  api(req,res,new URL(req.url,'http://localhost')).then(handled=>{if(handled===false){res.writeHead(404);res.end();}});
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const base='http://127.0.0.1:'+server.address().port;
const request=(url,method='GET',body)=>fetch(base+url,{method,headers:{'content-type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});
after(async()=>{await new Promise(resolve=>server.close(resolve));db.close();fs.rmSync(dir,{recursive:true,force:true});});

test('native identity reply loss keeps mutation pause until an authenticated confirmed restart',async()=>{
  handlers.status=async()=>({ok:true,restartRequired:false,status:{restartRequired:false}});
  handlers.apply=async()=>{throw Object.assign(new Error('Reply lost after mutation'),{code:'HYPERWATCH_IPC_OUTCOME_INDETERMINATE'});};
  const applied=await request('/api/settings/collection-identity','PUT',{kind:'service-account',account:'HOST\\monitor',password:'fixture-secret'});
  assert.equal(applied.status,502);
  assert.equal(runtime.isCollectionPaused(),true);
  const status=await request('/api/settings/collection-identity');
  assert.equal((await status.json()).restartRequired,true,'a same-SID status cannot clear an unknown password mutation');
  assert.equal(runtime.isCollectionPaused(),true);
  handlers.restart=async()=>{throw Object.assign(new Error('Restart reply lost'),{code:'HYPERWATCH_IPC_OUTCOME_INDETERMINATE'});};
  assert.equal((await request('/api/settings/collection-identity/restart','POST',{})).status,502);
  assert.equal(runtime.isCollectionPaused(),true);
  handlers.restart=async()=>({ok:true,collectorRestarted:true,restartScheduled:false,status:{restartRequired:false}});
  assert.equal((await request('/api/settings/collection-identity/restart','POST',{})).status,200);
  assert.equal(runtime.isCollectionPaused(),false);
});

test('permission checks belong to the Collector account that ran them',async()=>{
  let sid='S-1-5-21-1-2-3-1001';
  const status=()=>({serviceManaged:true,running:true,restartRequired:false,configuredKind:'gmsa',configuredAccount:'D\\'+sid.slice(-4)+'$',configuredSid:sid});
  handlers.status=async()=>({ok:true,restartRequired:false,status:status()});
  const change=next=>async()=>{const previousSid=sid;sid=next;return {ok:true,applied:true,restartRequired:false,previousSid,status:status()};};
  for(const id of ['integrated','stored'])store.insertTarget({id,name:id,endpoint:id+'.test',enabled:true,createdAt:new Date().toISOString(),pollIntervalSeconds:60,targetType:'standalone'});
  db.prepare("UPDATE clusters SET authentication_mode='stored' WHERE id='stored'").run();
  const prove=()=>{for(const id of ['integrated','stored'])store.saveClusterDiagnostics(id,{ok:true,checks:[]});};
  const proven=()=>['integrated','stored'].map(id=>Boolean(store.getTarget(id).lastDiagnostics));
  const apply=()=>request('/api/settings/collection-identity','PUT',{kind:'gmsa',account:'D\\next$'});
  await request('/api/settings/collection-identity');prove();
  handlers.apply=change(sid);
  assert.equal((await (await apply()).json()).permissionChecksCleared,false);
  assert.deepEqual(proven(),[true,true],'the same account keeps its checks');
  handlers.apply=change('S-1-5-21-1-2-3-1002');
  assert.equal((await (await apply()).json()).permissionChecksCleared,true);
  assert.deepEqual(proven(),[false,true],'a new account must prove its own access; a stored credential is unaffected');
  prove();sid='S-1-5-21-1-2-3-1003';
  await request('/api/onboarding/readiness');
  assert.deepEqual(proven(),[false,true],'a change made outside the application counts too');
});

test('a proven refusal of a credential leaves collection running and accepts a corrected one',async()=>{
  handlers.apply=async()=>{throw new Error('Credential probe rejected service logon.');};
  const body={kind:'service-account',account:'HOST\\monitor',password:'fixture-secret'};
  assert.equal((await request('/api/settings/collection-identity','PUT',body)).status,502);
  assert.equal(runtime.isCollectionPaused(),false);
  handlers.apply=async()=>({ok:true,restartRequired:false,status:{restartRequired:false}});
  assert.equal((await request('/api/settings/collection-identity','PUT',body)).status,200);
});
