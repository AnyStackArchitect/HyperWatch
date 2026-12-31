// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {permissionProofReady} from '../src/permission-proof.mjs';
import {evaluateStandalone} from '../src/health.mjs';
import {normalizeStandaloneRaw} from '../src/collector.mjs';
import {alertRecoveryEvidence} from '../src/alert-observation.mjs';
import {defaultThresholdPolicy,normalizeThresholdPolicy} from '../src/thresholds.mjs';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-remediation-evidence-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});
const policy=defaultThresholdPolicy();
const checks=type=>(type==='standalone'?['identity','token','hyperv','cim','remoteHostState','performance','vmMetadata']:
  ['cluster','clusterIdentityContinuity','hyperv','cim','remoteHostState','performance','vmMetadata','quorum','cau']).map(id=>({id,status:'ok'}));

test('permission readiness requires explicit full affirmative evidence for each applicable surface',()=>{
  for(const type of ['standalone','cluster']){
    const good={ok:true,targetType:type,checks:checks(type)};
    assert.equal(permissionProofReady(good,type),true);
    for(const value of [null,[],{}, {checks:good.checks},{...good,ok:false},{...good,ok:'true'},
      {...good,targetType:type==='standalone'?'cluster':'standalone'}, {...good,checks:[]},
      {...good,checks:[...good.checks,good.checks[0]]}, {...good,checks:[...good.checks,{id:'extra',status:'failed'}]}]){
      assert.equal(permissionProofReady(value,type),false,JSON.stringify(value));
    }
    for(let i=0;i<good.checks.length;i++){
      assert.equal(permissionProofReady({...good,checks:good.checks.filter((_,j)=>i!==j)},type),false);
      for(const status of [undefined,'unknown','notApplicable','failed',true]){
        assert.equal(permissionProofReady({...good,checks:good.checks.map((c,j)=>i===j?{...c,status}:c)},type),false);
      }
    }
  }
  const optional={ok:true,checks:checks('cluster').map(c=>c.id==='vmMetadata'?{...c,status:'notApplicable',notApplicableReason:'no-vms'}:
    c.id==='cau'?{...c,status:'notApplicable',notApplicableReason:'role-not-configured'}:c)};
  assert.equal(permissionProofReady(optional,'cluster'),true);
  optional.checks.find(c=>c.id==='hyperv').status='failed';
  assert.equal(permissionProofReady(optional,'cluster'),false);
});

const host={name:'HV01',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:60,networkBytesPerSec:0,pendingReboot:false};
const vm={id:'vm-1',name:'APP',host:'HV01',state:'Running',memoryStartupBytes:10,checkpointStatusKnown:true,checkpointCount:0,
  oldestCheckpointAgeDays:null,storageStatusKnown:true,vhdBytes:0,guestNetworkStatusKnown:true,ipAddresses:[]};
const fingerprint=(id,category,resource,key)=>`${id}|${category}|${resource}|${key}`;
const signal=(id,kind,resource,key)=>({id:id+'-'+key,clusterId:id,clusterName:id,resourceKind:kind,resource,category:'collection',severity:'warning',
  title:key,message:key,active:true,firstSeenAt:new Date().toISOString(),lastSeenAt:new Date().toISOString(),fingerprint:fingerprint(id,'collection',resource,key)});
let clock=Date.now();
const snapshot=(id,nodes=[host],vms=[vm],signals=[],thresholdPolicy=policy)=>{
  const s={clusterId:id,clusterName:id,targetType:'standalone',stableIdentity:'11111111-2222-3333-4444-555555555555',
    collectedAt:new Date(clock+=1000).toISOString(),nodes,vms,csvs:[],
    vmInventory:{complete:true,identityVerified:true,expectedIds:vms.map(v=>v.id)}};
  return Object.assign(s,evaluateStandalone({targetId:id,targetName:id,nodes,vms,signals,thresholdPolicy}));
};
const insert=id=>store.insertTarget({id,name:id,endpoint:id+'.invalid',targetType:'standalone',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});

test('standalone CPU memory reboot host-state and checkpoint lifecycles open, remain unverified, resolve and recur',()=>{
  const id='standalone-lifecycle';insert(id);
  const failingHost={...host,state:'Down',cpuPercent:99,memoryFreeBytes:1,pendingReboot:true};
  const failingVm={...vm,checkpointCount:1,oldestCheckpointAgeDays:30};
  const opened=store.commitSuccessfulPoll(snapshot(id,[failingHost],[failingVm]));assert.equal(opened.filter(t=>t.type==='new').length,5);
  const unknownHost={...host,state:'Up',cpuPercent:null,memoryTotalBytes:null,memoryFreeBytes:null,pendingReboot:null};
  const unknownVm={...vm,checkpointStatusKnown:false,checkpointCount:null};
  store.commitSuccessfulPoll(snapshot(id,[unknownHost],[unknownVm]));
  const active=store.listActiveAlerts().filter(a=>a.clusterId===id);
  assert.equal(active.filter(a=>a.observationState==='unverified').length,4);
  const stored=store.getLatestSnapshot(id);assert.equal(stored.health.model,'standalone');assert.equal(stored.health.resiliency,null);
  assert.equal(stored.health.observationComplete,false);assert.deepEqual(stored.health.dimensions.compute.max,45);
  assert.equal(stored.health.evidenceComplete,false);assert.equal(stored.health.score,null);
  assert.equal(store.getSampledSnapshotsSince(id,new Date(Date.now()-60000).toISOString(),1).at(-1).health.model,'standalone');
  const recovered=store.commitSuccessfulPoll(snapshot(id));assert.ok(recovered.filter(t=>t.type==='resolved').length>=4);
  assert.equal(store.listActiveAlerts().filter(a=>a.clusterId===id).length,0);
  assert.equal(store.getLatestSnapshot(id).health.score,100);
  const recurrence=store.commitSuccessfulPoll(snapshot(id,[failingHost],[failingVm]));assert.equal(recurrence.filter(t=>t.type==='new').length,5);
  store.commitSuccessfulPoll(snapshot(id));
});

test('successful partial poll preserves unknown health when collection alerts are suppressed',()=>{
  const id='suppressed-collection-evidence';insert(id);
  const thresholdPolicy=normalizeThresholdPolicy({families:{clusters:{[id]:{collection:false}}}});
  const unavailable=signal(id,'host','HV01','Host CPU telemetry unavailable');
  store.commitSuccessfulPoll(snapshot(id,[{...host,cpuPercent:null}],[],[unavailable],thresholdPolicy));
  const partial=store.getLatestSnapshot(id);
  assert.equal(partial.alerts.some(alert=>alert.category==='collection'),false);
  assert.equal(partial.health.evidenceComplete,false);
  assert.equal(partial.health.score,null);
  assert.equal(store.getCluster(id).lastError,null);

  const unmarked=snapshot(id,[host],[],[],thresholdPolicy);
  delete unmarked.health.evidenceComplete;
  store.commitSuccessfulPoll(unmarked);
  assert.equal(store.getLatestSnapshot(id).health.evidenceComplete,false);
  assert.equal(store.getLatestSnapshot(id).health.score,null);

  store.commitSuccessfulPoll(snapshot(id,[host],[],[],thresholdPolicy));
  const complete=store.getLatestSnapshot(id);
  assert.equal(complete.health.evidenceComplete,true);
  assert.equal(complete.health.score,100);
});

test('native and evaluator standalone collection conditions require their own complete evidence to resolve',()=>{
  const cases=[
    ['host','HV01','Host CPU telemetry',s=>s.nodes[0].cpuPercent=null],
    ['host','HV01','Host CPU telemetry unavailable',s=>s.nodes[0].cpuPercent=null],
    ['host','HV01','Host memory telemetry',s=>s.nodes[0].memoryFreeBytes=null],
    ['host','HV01','Host memory telemetry unavailable',s=>s.nodes[0].memoryFreeBytes=101],
    ['host','HV01','Host network telemetry unavailable',s=>s.nodes[0].networkBytesPerSec=null],
    ['host','HV01','Pending reboot telemetry',s=>s.nodes[0].pendingReboot=null],
    ['host','condition-lifecycle','Standalone host telemetry',s=>s.nodes=[]],
    ['host','HV01','Host stable identity unavailable',s=>s.stableIdentity=null],
    ['host','HV01','Host stable identity invalid',s=>s.stableIdentity='00000000-0000-0000-0000-000000000000'],
    ['vm','APP','VM checkpoint telemetry',s=>s.vms[0].checkpointStatusKnown=false],
    ['vm','APP','VM checkpoint telemetry unavailable',s=>s.vms[0].checkpointCount=null],
    ['vm','APP','VM storage telemetry',s=>s.vms[0].storageStatusKnown=false],
    ['vm','APP','VM storage telemetry unavailable',s=>s.vms[0].vhdBytes=null],
    ['vm','APP','VM guest network telemetry unavailable',s=>s.vms[0].guestNetworkStatusKnown=false],
    ['vm','APP','VM memory configuration telemetry unavailable',s=>s.vms[0].memoryStartupBytes=null],
    ['standalone','condition-lifecycle','Standalone VM inventory incomplete',s=>s.vmInventory.complete=false]
  ];
  const id='condition-lifecycle';insert(id);
  for(const [kind,resource,key,lose] of cases){
    const a=signal(id,kind,resource,key),first=snapshot(id);first.alerts=[a];store.commitSuccessfulPoll(first);
    const lost=structuredClone(snapshot(id));lose(lost);lost.alerts=[];lost.observedConditions=[a.fingerprint];
    store.commitSuccessfulPoll(lost);
    const retained=store.listActiveAlerts().find(x=>x.fingerprint===a.fingerprint);assert.equal(retained?.observationState,'unverified',key);
    const transitions=store.commitSuccessfulPoll(snapshot(id));assert.equal(transitions.find(x=>x.alert.fingerprint===a.fingerprint)?.type,'resolved',key);
    assert.equal(store.listActiveAlerts().filter(x=>x.clusterId===id).length,0,key);
  }
});

test('VM telemetry recovery cannot transfer old identity to reused name, and restart preserves unverified state',()=>{
  const id='vm-identity-lifecycle';insert(id);
  const alert=signal(id,'vm','APP','VM storage telemetry');const first=snapshot(id);first.alerts=[alert];store.commitSuccessfulPoll(first);
  const replaced=snapshot(id,[host],[{...vm,id:'vm-2'}]);replaced.vmInventory.complete=false;
  assert.equal(alertRecoveryEvidence(alert,replaced,policy,first,vm.id).state,'unverified');
  store.commitSuccessfulPoll(replaced);
  assert.equal(store.getSetting('alert-observation:'+id,{})[alert.fingerprint].resourceId,vm.id);
  // Reload the persisted row as a new runtime would; a healthy replacement is removal, not recovery.
  const persisted=store.listActiveAlerts().find(a=>a.fingerprint===alert.fingerprint);
  const replacement=snapshot(id,[host],[{...vm,id:'vm-2'}]);
  assert.equal(alertRecoveryEvidence(persisted,replacement,policy,null,vm.id).state,'resource-removed');
  assert.equal(store.commitSuccessfulPoll(replacement).find(t=>t.alert.fingerprint===alert.fingerprint)?.type,'resource-removed');
});

test('a standalone observedConditions declaration cannot clear an unknown telemetry condition',()=>{
  const alert=signal('s','host','HV01','Unsupported telemetry condition');
  const partial=snapshot('s');partial.observedConditions=[alert.fingerprint];
  assert.equal(alertRecoveryEvidence(alert,partial,policy).state,'unverified');
});

test('permission readiness rejects diagnostic proof from a different or unbound standalone host',()=>{
  const identity='11111111-2222-3333-4444-555555555555';
  const proof={ok:true,targetType:'standalone',stableIdentity:identity,checks:checks('standalone')};
  assert.equal(permissionProofReady(proof,'standalone',identity.toUpperCase()),true);
  assert.equal(permissionProofReady(proof,'standalone','22222222-2222-3333-4444-555555555555'),false);
  assert.equal(permissionProofReady(proof,'standalone',null),false);
});

test('host and VM rename recovery follows durable identities after intervening incomplete polls',()=>{
  const id='rename-recovery';insert(id);
  const failing=snapshot(id,[{...host,cpuPercent:99}],[{...vm,checkpointCount:1,oldestCheckpointAgeDays:30}],
    [{category:'collection',resourceKind:'vm',resource:vm.name,title:'VM storage telemetry unavailable'}]);
  store.commitSuccessfulPoll(failing);
  const lost=snapshot(id,[{...host,name:'HV-NEW',cpuPercent:null}],[{...vm,name:'APP-NEW',checkpointStatusKnown:false,storageStatusKnown:false}]);
  lost.alerts=[];store.commitSuccessfulPoll(lost);
  assert.equal(store.listActiveAlerts().filter(a=>a.clusterId===id).length,3);
  const restarted=store.getSetting('alert-observation:'+id,{});
  assert.equal(restarted[fingerprint(id,'compute',host.name,'Host CPU')].resourceId,failing.stableIdentity);
  const healthy=snapshot(id,[{...host,name:'HV-NEW'}],[{...vm,name:'APP-NEW'}]);
  const result=store.commitSuccessfulPoll(healthy);
  assert.equal(result.filter(t=>t.type==='resolved').length,3);
  assert.equal(store.listActiveAlerts().filter(a=>a.clusterId===id).length,0);
  const wrongHost=structuredClone(healthy);wrongHost.stableIdentity='22222222-2222-3333-4444-555555555555';
  assert.equal(alertRecoveryEvidence(failing.alerts.find(a=>a.category==='compute'),wrongHost,policy,null,failing.stableIdentity).state,'unverified');
});

test('a renamed resource still in trouble closes the old name without reporting recovery',()=>{
  const id='rename-still-failing';insert(id);
  const failing=snapshot(id,[{...host,cpuPercent:99}],[{...vm,checkpointCount:1,oldestCheckpointAgeDays:30,storageStatusKnown:false}]);
  store.commitSuccessfulPoll(failing);
  const renamed=snapshot(id,[{...host,name:'HV-NEW',cpuPercent:99}],[{...vm,name:'APP-NEW',checkpointCount:1,oldestCheckpointAgeDays:30,storageStatusKnown:false}]);
  const expectedScore=renamed.health.score;
  const result=store.commitSuccessfulPoll(renamed);
  assert.equal(result.filter(t=>t.type==='resource-renamed').length,3);
  assert.equal(result.filter(t=>t.type==='resolved').length,0);
  assert.equal(store.listActiveAlerts().filter(a=>a.clusterId===id).length,3);
  assert.equal(store.getLatestSnapshot(id).health.score,expectedScore);
  store.commitSuccessfulPoll(snapshot(id,[{...host,name:'HV-NEW'}],[{...vm,name:'APP-NEW'}]));
});

test('a fresh runtime retains unverified standalone alerts and model then proves recovery after restart',()=>{
  const restartDir=path.join(dir,'restart');
  const common=`const db=await import('./src/db.mjs');const {evaluateStandalone}=await import('./src/health.mjs');
    const sample=cpu=>{const nodes=[{name:'HV',state:'Up',cpuPercent:cpu,memoryTotalBytes:100,memoryFreeBytes:50,pendingReboot:false}];
      return {clusterId:'restart',clusterName:'HV',targetType:'standalone',collectedAt:new Date().toISOString(),nodes,vms:[],csvs:[],
        ...evaluateStandalone({targetId:'restart',targetName:'HV',nodes,vms:[]})};};`;
  const run=source=>execFileSync(process.execPath,['--input-type=module','-e',common+source],
    {encoding:'utf8',env:{...process.env,HYPERWATCH_DATA_DIR:restartDir}});
  run(`db.insertTarget({id:'restart',name:'HV',endpoint:'restart.invalid',targetType:'standalone',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});
    db.commitSuccessfulPoll(sample(99));db.commitSuccessfulPoll(sample(null));db.db.close();`);
  const restarted=JSON.parse(run(`const before={alerts:db.listActiveAlerts(),snapshot:db.getLatestSnapshot('restart')};
    const transitions=db.commitSuccessfulPoll(sample(10));console.log(JSON.stringify({before,transitions,after:db.listActiveAlerts()}));db.db.close();`));
  assert.ok(restarted.before.alerts.some(a=>a.observationState==='unverified'));
  assert.equal(restarted.before.snapshot.health.model,'standalone');
  assert.equal(restarted.before.snapshot.health.observationComplete,false);
  assert.equal(restarted.after.length,0);assert.ok(restarted.transitions.some(t=>t.type==='resolved'));
});

test('an invalid number of a standalone host raises an alert that the next valid answer closes',()=>{
  const id='invalid-number-lifecycle';insert(id);
  const poll=change=>{
    const raw={stableIdentity:'11111111-2222-3333-4444-555555555555',nodes:[{...host}],vms:[{...vm}],storage:[],signals:[],
      vmInventory:{complete:true,expectedCount:1,collectedCount:1,identityVerified:true,expectedIds:[vm.id],observedIds:[vm.id]}};
    change(raw);
    const s=normalizeStandaloneRaw(raw,{id,name:id,endpoint:id+'.invalid'},policy,'powershell');
    s.collectedAt=new Date(clock+=1000).toISOString();
    return store.commitSuccessfulPoll(s);
  };
  for(const [title,change] of [
    ['VM checkpoint telemetry unknown',raw=>{raw.vms[0].checkpointCount='<i>1</i>';}],
    ['VM storage telemetry unknown',raw=>{raw.vms[0].vhdBytes='<i>1</i>';}],
    ['Host network telemetry unavailable',raw=>{raw.nodes[0].networkBytesPerSec='<i>1</i>';}],
    ['Host CPU telemetry unknown',raw=>{raw.nodes[0].cpuPercent='<i>1</i>';}]
  ]){
    assert.deepEqual(poll(change).map(item=>[item.type,item.alert.title]),[['new',title]]);
    assert.equal(store.getLatestSnapshot(id).health.score,null,title);
    assert.deepEqual(poll(()=>{}).map(item=>[item.type,item.alert.title]),[['resolved',title]]);
    assert.equal(store.getLatestSnapshot(id).health.score,100,title);
  }
});
