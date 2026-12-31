// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';import assert from 'node:assert/strict';import {spawn} from 'node:child_process';import {DatabaseSync} from 'node:sqlite';import {mkdtemp,rm} from 'node:fs/promises';import net from 'node:net';import http from 'node:http';import os from 'node:os';import path from 'node:path';import {once} from 'node:events';
import {gatewayConfigurationIdentity} from '../src/managed-gateway.mjs';
test('HW-05 direct token API fails closed on configuration, stale time and old VM evidence',async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'hw-rdp-http-'));
 const listener=net.createServer();listener.listen(0,'127.0.0.1');await once(listener,'listening');const port=listener.address().port;await new Promise(r=>listener.close(r));
 const child=spawn(process.execPath,['src/bootstrap.mjs'],{env:{...process.env,NODE_ENV:'test',PORT:String(port),HYPERWATCH_DATA_DIR:dir,HYPERWATCH_COLLECTOR_MODE:'mock',HYPERWATCH_MOCK_CLUSTER_IDENTITY:'33333333-3333-4333-8333-333333333333',HYPERWATCH_SEED_DEMO:'false',HYPERWATCH_AUTH_MODE:'disabled',HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true',HYPERWATCH_GUACAMOLE_JSON_SECRET:'0123456789abcdef0123456789abcdef'},stdio:['ignore','pipe','pipe']});
 let log='';child.stdout.on('data',c=>log+=c);child.stderr.on('data',c=>log+=c);const base='http://127.0.0.1:'+port;let db;
 const api=(url,method='GET',data)=>fetch(base+url,{method,headers:{'content-type':'application/json'},...(data===undefined?{}:{body:JSON.stringify(data)})});
 try{
  let ready=false;for(let i=0;i<100;i++){await new Promise(r=>setTimeout(r,30));try{if((await api('/api/health')).ok){ready=true;break}}catch{}}assert.ok(ready,log);
  const createdResponse=await api('/api/clusters','POST',{name:'RDP-RACE-CLUSTER',endpoint:'rdp-race.local',pollIntervalSeconds:3600,enabled:true});
  assert.equal(createdResponse.status,201);
  const c=await createdResponse.json();const vm=c.snapshot.vms.find(v=>v.state==='Running');assert.ok(vm);
  db=new DatabaseSync(path.join(dir,'hyperwatch.db'));db.exec('PRAGMA busy_timeout=5000');
  const policy={enabled:true,provider:'guacamole',baseUrl:'https://broker.example.test/guacamole',allowOperator:true,tokenTtlSeconds:30,redirection:{}};
  db.prepare("INSERT INTO settings(key,value_json) VALUES('remote-access-policy',?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json").run(JSON.stringify(policy));
  // Synthetic component precondition for the stale-inventory/race checks below;
  // actual server-owned receipt creation is covered by managed-gateway routes
  // and the smoke TLS exchange, not claimed as native gateway acceptance here.
  const receipt={status:'paired-authentication-verified',checkedAt:new Date().toISOString(),configurationIdentity:gatewayConfigurationIdentity({mode:'external-linux',baseUrl:policy.baseUrl},'0123456789abcdef0123456789abcdef')};
  db.prepare("INSERT INTO settings(key,value_json) VALUES('remote-access-gateway-receipt',?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json").run(JSON.stringify(receipt));
  db.prepare("INSERT INTO settings(key,value_json) VALUES('remote-access-overrides',?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json").run(JSON.stringify({[c.id]:{[vm.id]:'192.0.2.10'}}));
  const fingerprint='sha256:'+'ab:'.repeat(31)+'ab';
  const approveCertificate=target=>db.prepare("INSERT INTO settings(key,value_json) VALUES('remote-access-certificates',?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json").run(JSON.stringify({[c.id]:{[vm.id]:{target,fingerprint,approvedBy:'TEST\\admin',approvedAt:new Date().toISOString()}}}));
  approveCertificate('192.0.2.10');
  const original=structuredClone(c.snapshot);const observed=new Date().toISOString();original.collectedAt=observed;
  const latest=db.prepare('SELECT id FROM snapshots WHERE cluster_id=? ORDER BY collected_at DESC LIMIT 1').get(c.id).id;
  const currentRevision=()=>{
    const raw=db.prepare('SELECT value_json FROM settings WHERE key=?').get('cluster-revision:'+c.id)?.value_json;
    const value=raw?JSON.parse(raw):c.configurationRevision;
    assert.ok(value,'test fixture requires a current cluster configuration revision');
    return String(value);
  };
  const restore=()=>{
    const endpoint=String(db.prepare('SELECT endpoint FROM clusters WHERE id=?').get(c.id)?.endpoint||'');
    const snapshot=structuredClone(original);
    snapshot.collectedAt=observed;
    snapshot.collection={...(snapshot.collection||{}),configurationRevision:currentRevision(),endpoint,mode:'mock'};
    db.prepare('UPDATE snapshots SET payload_json=?,collected_at=? WHERE id=?').run(JSON.stringify(snapshot),observed,latest);
    db.prepare('UPDATE clusters SET last_poll_at=?,last_attempt_at=?,last_success_at=?,last_error=NULL,poll_interval_seconds=3600,enabled=1 WHERE id=?').run(observed,observed,observed,c.id);
  };restore();
  const launch=()=>api(`/api/clusters/${c.id}/vms/${vm.id}/rdp/sessions`,'POST',{});
  const putOverride=target=>api(`/api/clusters/${c.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:target});
  const startSlowOverride=target=>{
   const body=Buffer.from(JSON.stringify({preferredTarget:target}));
   let request;
   const response=new Promise((resolve,reject)=>{
    request=http.request({host:'127.0.0.1',port,method:'PUT',path:`/api/clusters/${c.id}/vms/${vm.id}/rdp`,headers:{'content-type':'application/json','content-length':body.length}},res=>{
     let data='';res.setEncoding('utf8');res.on('data',chunk=>data+=chunk);res.on('end',()=>resolve({status:res.statusCode,data}));
    });
    request.on('error',reject);
    request.write(body.subarray(0,1));
   }).then(value=>({value,error:null}),error=>({value:null,error}));
   return{response,finish:()=>request.end(body.subarray(1))};
  };
  const savedOverride=()=>JSON.parse(db.prepare("SELECT value_json FROM settings WHERE key='remote-access-overrides'").get()?.value_json||'{}')?.[c.id]?.[vm.id]||'';
  assert.equal((await launch()).status,201);
  const writeReceipt=value=>db.prepare("UPDATE settings SET value_json=? WHERE key='remote-access-gateway-receipt'").run(JSON.stringify(value));
  writeReceipt({...receipt,checkedAt:new Date(Date.now()-360000).toISOString()});
  assert.equal((await launch()).status,409,'legacy inferred-external policy must not bypass expired pairing evidence');
  writeReceipt(receipt);
  db.prepare('UPDATE clusters SET enabled=0 WHERE id=?').run(c.id);assert.equal((await launch()).status,409);restore();
  db.prepare('UPDATE clusters SET last_error=? WHERE id=?').run('collection failed',c.id);assert.equal((await launch()).status,409);restore();
  const old=new Date(Date.now()-600000).toISOString();db.prepare('UPDATE snapshots SET payload_json=? WHERE id=?').run(JSON.stringify({...original,collectedAt:old}),latest);db.prepare('UPDATE clusters SET last_success_at=? WHERE id=?').run(old,c.id);
  assert.equal((await launch()).status,409);
  assert.equal(savedOverride(),'192.0.2.10');
  assert.equal((await putOverride('192.0.2.99')).status,409,'stale inventory must not authorize persistent RDP override mutation');
  assert.equal(savedOverride(),'192.0.2.10','rejected stale override mutation changed saved configuration');
  restore();
  db.prepare('UPDATE snapshots SET payload_json=? WHERE id=?').run(JSON.stringify({...original,collectedAt:'invalid'}),latest);assert.equal((await launch()).status,409);restore();
  const update=endpoint=>api(`/api/clusters/${c.id}`,'PUT',{name:c.name,endpoint,pollIntervalSeconds:3600,enabled:true,collectionProfileId:'primary'});
  const slow=startSlowOverride('192.0.2.99');
  await new Promise(resolve=>setTimeout(resolve,100));
  assert.equal((await update('race.example.test')).status,200);
  slow.finish();
  const slowResult=await slow.response;
  if(slowResult.error) throw slowResult.error;
  assert.equal(slowResult.value.status,409,'cluster configuration changed while override body was in flight');
  assert.equal(savedOverride(),'192.0.2.10','raced stale override request mutated saved configuration');
  assert.equal((await update(c.endpoint)).status,200);restore();
  assert.equal((await update('changed.example.test')).status,200);assert.equal((await launch()).status,409);
  assert.equal((await update(c.endpoint)).status,200);assert.equal((await launch()).status,409,'A-B-A must not resurrect old evidence');restore();
  assert.equal((await api(`/api/clusters/${c.id}/vms/nonexistent-old-id/rdp/sessions`,'POST',{})).status,404);
  const shown=(await(await api('/api/clusters')).json()).find(x=>x.id===c.id);assert.equal(shown.snapshot.vms.find(x=>x.id===vm.id).rdp.available,true);
  db.prepare("DELETE FROM settings WHERE key='remote-access-overrides'").run();
  const currentSnapshot=JSON.parse(db.prepare('SELECT payload_json FROM snapshots WHERE id=?').get(latest).payload_json),currentVm=currentSnapshot.vms.find(x=>x.id===vm.id);
  currentVm.ipAddresses=['192.0.2.20'];currentVm.guestNetworkStatusKnown=true;
  const saveCurrent=()=>db.prepare('UPDATE snapshots SET payload_json=? WHERE id=?').run(JSON.stringify(currentSnapshot),latest);
  // Guest address telemetry never chooses the target: the certificate approval
  // still binds the Admin-approved 192.0.2.10, not the newly reported address.
  saveCurrent();const pinned=await launch();assert.equal(pinned.status,201);
  assert.equal((await pinned.json()).launch.target,'192.0.2.10','guest-reported addresses must not steer an approved launch');
  approveCertificate('192.0.2.20');const fresh=await launch();assert.equal(fresh.status,201);
  assert.equal((await fresh.json()).launch.target,'192.0.2.20');
  const decorated=(await(await api('/api/clusters')).json()).find(x=>x.id===c.id).snapshot.vms.find(x=>x.id===vm.id);
  assert.equal(decorated.rdp.target,'192.0.2.20');assert.equal(decorated.rdp.source,'approved-certificate');
  for(const change of [{guestNetworkStatusKnown:false},{guestNetworkStatusKnown:true,ipAddresses:['192.0.2.30','192.0.2.31']}]){
    Object.assign(currentVm,change);saveCurrent();const steered=await launch();assert.equal(steered.status,201);
    assert.equal((await steered.json()).launch.target,'192.0.2.20','changed guest telemetry must not replace the approved target');
  }
  db.prepare("DELETE FROM settings WHERE key='remote-access-certificates'").run();
  currentVm.ipAddresses=['192.0.2.20'];saveCurrent();assert.equal((await launch()).status,409,'a discovered address alone must not authorize launch');
  const suggested=(await(await api('/api/clusters')).json()).find(x=>x.id===c.id).snapshot.vms.find(x=>x.id===vm.id);
  assert.equal(suggested.rdp.state,'target-approval-required');

 }finally{db?.close();child.kill('SIGTERM');await Promise.race([once(child,'exit'),new Promise(r=>setTimeout(r,3000))]);if(child.exitCode===null)child.kill('SIGKILL');await rm(dir,{recursive:true,force:true,maxRetries:10,retryDelay:100});}
});
