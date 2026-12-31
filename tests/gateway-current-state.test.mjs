// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createGatewayCurrentState} from '../src/gateway-current-state.mjs';
import {createGatewaySessionPolicy} from '../src/gateway-session-policy.mjs';
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
const binding={sid:principal.sid,clusterId:'cluster',vmId:'vm'};
const certificate='sha256:'+'ab:'.repeat(31)+'ab';
const priorMode=process.env.HYPERWATCH_COLLECTOR_MODE;process.env.HYPERWATCH_COLLECTOR_MODE='powershell';
test.after(()=>{if(priorMode===undefined)delete process.env.HYPERWATCH_COLLECTOR_MODE;else process.env.HYPERWATCH_COLLECTOR_MODE=priorMode;});
function fixture(){
  let clock=0,reads=0;const wall=Date.parse('2026-10-21T12:00:00Z'),options={};
  const cluster={name:'Cluster',enabled:true,stableIdentity:'cluster-identity',configurationRevision:'revision',endpoint:'host.test',lastSuccessfulPollAt:new Date(wall).toISOString()};
  const snapshot={clusterIdentity:cluster.stableIdentity,collectedAt:cluster.lastSuccessfulPollAt,
    collection:{configurationRevision:'revision',mode:'powershell',endpoint:'host.test'},
    vmInventory:{complete:true,identityVerified:true,expectedIds:['vm'],observedIds:['vm'],expectedCount:1,collectedCount:1},
    vms:[{id:'vm',name:'VM',state:'running',ipAddresses:['10.20.30.40'],guestNetworkStatusKnown:true}]};
  const policy={enabled:true,provider:'guacamole',baseUrl:'',allowOperator:true,tokenTtlSeconds:30,gatewayMode:'local-wsl',
    redirection:{clipboardCopy:false,clipboardPaste:false,printing:false,drive:false,audio:false,microphone:false}};
  const settings={'remote-access-policy':policy,'remote-access-overrides':{},'remote-access-certificates':{cluster:{vm:{target:'10.20.30.40',fingerprint:certificate}}}};
  const provider=createGatewayCurrentState({getCluster:id=>{reads++;assert.equal(id,'cluster');return cluster;},
    getLatestSnapshot:id=>{reads++;assert.equal(id,'cluster');return snapshot;},getSetting:key=>{reads++;options.read?.();return settings[key];},now:()=>clock,wallNow:()=>options.wall===undefined?wall:options.wall});
  const observe=(change={})=>provider.observe({hyperwatchUser:{...principal,...change},hyperwatchAuthenticatedAt:clock});
  return {provider,observe,now:()=>clock,cluster,snapshot,policy,settings,options,get reads(){return reads;},advance:value=>{clock=value;}};
}

test('current provider is inert and derives current private policy and target only from durable records and a fresh SID observation',async()=>{
  const f=fixture();assert.equal(f.reads,0);await assert.rejects(f.provider.readCurrent(binding));f.observe();
  const value=await f.provider.readCurrent(binding);assert.equal(value.target,'10.20.30.40');assert.equal(value.certificate,certificate);assert.equal(value.principal.observedAt,0);
  assert.deepEqual(value.selection,{clusterId:'cluster',vmId:'vm',clusterName:'Cluster',vmName:'VM'});assert.notEqual(value.policy,f.policy);
  const lease=await createGatewaySessionPolicy({principal:{...principal,observedAt:0},clusterId:'cluster',vmId:'vm',readCurrent:f.provider.readCurrent,now:f.now});
  await lease.authorize();assert.equal(lease.plan.user,principal.name);assert.equal(lease.plan.target,'10.20.30.40');assert.equal(lease.plan.certificate,certificate);
});

test('current policy target role configuration and inventory changes invalidate the actual lease',async()=>{
  for(const mutate of [f=>{f.advance(1);f.observe({role:'Reader'});},f=>f.policy.redirection.drive=true,f=>f.settings['remote-access-overrides']={cluster:{vm:'10.20.30.41'}},
    f=>f.settings['remote-access-certificates']={cluster:{vm:{target:'10.20.30.40',fingerprint:'sha256:'+'cd:'.repeat(31)+'cd'}}},
    f=>f.cluster.configurationRevision='changed',f=>f.snapshot.vms[0].state='stopped',f=>f.snapshot.vmInventory.identityVerified=false,f=>f.cluster.lastError='FAILED']){
    const f=fixture();f.observe();const lease=await createGatewaySessionPolicy({principal,clusterId:'cluster',vmId:'vm',readCurrent:f.provider.readCurrent,now:f.now});
    mutate(f);await assert.rejects(lease.authorize());assert.equal(lease.revoked,true);
  }
});

test('unproven snapshot identities missing current metadata mock collection and ambiguous addresses never authorize a target',async()=>{
  for(const mutate of [f=>delete f.cluster.stableIdentity,f=>f.snapshot.clusterIdentity='foreign',f=>f.snapshot.targetType='standalone',
    f=>f.snapshot.vms.push({...f.snapshot.vms[0]}),f=>f.snapshot.collection.mode='mock',f=>f.snapshot.collectedAt='2020-01-01T00:00:00Z',
    f=>f.settings['remote-access-overrides']={cluster:{vm:42}},f=>f.settings['remote-access-overrides']={cluster:{vm:'127.0.0.1'}},
    // HW-21: no approval, an approval for another target, or a malformed fingerprint never authorizes.
    f=>f.settings['remote-access-certificates']={},f=>{f.settings['remote-access-overrides']={cluster:{vm:'10.20.30.40'}};f.settings['remote-access-certificates']={cluster:{vm:{target:'10.20.30.41',fingerprint:certificate}}};},
    f=>f.settings['remote-access-certificates']={cluster:{vm:{target:'10.20.30.40',fingerprint:certificate.toUpperCase()}}},f=>f.settings['remote-access-certificates']=[]]){
    const f=fixture();f.observe();mutate(f);await assert.rejects(f.provider.readCurrent(binding));
  }
  // Guest address telemetry neither authorizes nor replaces the approved target.
  for(const mutate of [f=>f.snapshot.vms[0].ipAddresses=['10.20.30.41'],f=>f.snapshot.vms[0].ipAddresses.push('10.20.30.41'),f=>f.snapshot.vms[0].guestNetworkStatusKnown=false]){
    const g=fixture();g.observe();mutate(g);assert.equal((await g.provider.readCurrent(binding)).target,'10.20.30.40');
  }
  const f=fixture();f.observe();process.env.HYPERWATCH_COLLECTOR_MODE='mock';await assert.rejects(f.provider.readCurrent(binding));process.env.HYPERWATCH_COLLECTOR_MODE='powershell';
});

test('native proof expires after thirty silent seconds and a clock regression cannot be repaired into authority',async()=>{
  const f=fixture();f.observe();f.advance(29999);await f.provider.readCurrent(binding);f.advance(30000);await assert.rejects(f.provider.readCurrent(binding));
  const g=fixture();g.observe();g.advance(-1);await assert.rejects(g.provider.readCurrent(binding));g.advance(0);assert.throws(()=>g.observe());await assert.rejects(g.provider.readCurrent(binding));
});

test('principal capture ignores later request mutation, and a full list refuses only the user who does not fit',async()=>{
  const f=fixture(),request={hyperwatchUser:{...principal},hyperwatchAuthenticatedAt:0};f.provider.observe(request);request.hyperwatchUser.role='Admin';
  assert.equal((await f.provider.readCurrent(binding)).principal.role,'Operator');
  const seen=i=>f.provider.observe({hyperwatchUser:{...principal,sid:'S-1-5-21-'+i},hyperwatchAuthenticatedAt:f.now()});
  const current=i=>f.provider.readCurrent({...binding,sid:'S-1-5-21-'+i});
  for(let i=1;i<1024;i++)seen(i);
  seen(9999);await assert.rejects(current(9999));
  assert.equal((await current(1023)).principal.role,'Operator');assert.equal((await f.provider.readCurrent(binding)).principal.role,'Operator');
  f.advance(30000);seen(9999);assert.equal((await current(9999)).principal.role,'Operator');
  f.observe();assert.equal((await f.provider.readCurrent(binding)).principal.role,'Operator');
});

test('older reordered identity observations cannot undo demotion and final state reads retain the original deadline',async()=>{
  const f=fixture();f.observe();f.advance(1);f.observe({role:'Reader'});assert.throws(()=>f.provider.observe({hyperwatchUser:principal,hyperwatchAuthenticatedAt:0}));
  assert.equal((await f.provider.readCurrent(binding)).principal.role,'Reader');
  const g=fixture();g.observe();g.options.read=()=>g.advance(5000);await assert.rejects(g.provider.readCurrent(binding));
  assert.throws(()=>g.provider.observe({hyperwatchUser:{...principal,authType:'development'},hyperwatchAuthenticatedAt:5000}));g.provider.close();await assert.rejects(g.provider.readCurrent(binding));
});


test('conflicting equal-time proofs latch SID uncertainty and cannot resurrect an existing Operator lease',async()=>{
  const f=fixture();f.observe();f.observe(); // exact duplicate is idempotent
  const lease=await createGatewaySessionPolicy({principal,clusterId:'cluster',vmId:'vm',readCurrent:f.provider.readCurrent,now:f.now});
  assert.throws(()=>f.observe({role:'Reader'}));assert.throws(()=>f.observe());await assert.rejects(f.provider.readCurrent(binding));
  await assert.rejects(lease.authorize());assert.equal(lease.revoked,true);
  f.advance(1);f.observe();assert.equal((await f.provider.readCurrent(binding)).principal.role,'Operator');
  await assert.rejects(lease.authorize()); // a revoked old lease is never revived
});

test('invalid wall samples cannot turn old self-consistent inventory into current evidence',async()=>{
  for(const wall of [NaN,Infinity,-1,'0']){
    const f=fixture();f.observe();f.options.wall=wall;
    f.cluster.lastSuccessfulPollAt=f.snapshot.collectedAt='2020-01-01T00:00:00Z';await assert.rejects(f.provider.readCurrent(binding));
  }
});
