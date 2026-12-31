// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createGatewaySessionPolicy} from '../src/gateway-session-policy.mjs';
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
function fixture(){
  let clock=0,calls=0;
  const value={principal:{...principal,observedAt:0},selection:{clusterId:'cluster',vmId:'vm',clusterName:'Cluster',vmName:'VM'},
    policy:{enabled:true,provider:'guacamole',baseUrl:'',allowOperator:true,tokenTtlSeconds:30,gatewayMode:'local-wsl',
      redirection:{clipboardCopy:false,clipboardPaste:false,printing:false,drive:false,audio:false,microphone:false}},
    eligible:true,vmState:'running',inventoryIdentity:'actual-source-identity',target:'10.20.30.40',certificate:'sha256:'+'ab:'.repeat(31)+'ab'};
  const options={};
  const args={principal,clusterId:'cluster',vmId:'vm',now:()=>options.onNow?options.onNow(clock):clock,readCurrent:async binding=>{
    calls++;assert.deepEqual(binding,{sid:principal.sid,clusterId:'cluster',vmId:'vm'});assert.ok(Object.isFrozen(binding));
    if(options.read)await options.read();return value;
  }};
  return {value,args,options,get calls(){return calls;},advance:time=>{clock=time;}};
}
test('policy lease derives finite native plan from current trusted SID VM policy and inventory state',async()=>{
  const f=fixture(),lease=await createGatewaySessionPolicy(f.args);await lease.authorize();
  assert.ok(Object.isFrozen(lease));assert.ok(Object.isFrozen(lease.plan));assert.equal(lease.revoked,false);assert.equal(f.calls,2);
  assert.deepEqual(lease.plan,{user:'TEST\\user',cluster:'Cluster',vm:'VM',target:'10.20.30.40',certificate:'sha256:'+'ab:'.repeat(31)+'ab',ttl:30,copy:false,paste:false,print:false,drive:false,audio:false,microphone:false});
});
test('managed transfer grants remain Admin-only while ordinary Operator redirection remains available',async()=>{
  const operator=fixture();Object.assign(operator.value.policy.redirection,{clipboardCopy:true,clipboardPaste:true,printing:true,drive:true,audio:true,microphone:true});
  const operatorLease=await createGatewaySessionPolicy(operator.args);
  assert.deepEqual(operatorLease.plan,{user:'TEST\\user',cluster:'Cluster',vm:'VM',target:'10.20.30.40',certificate:'sha256:'+'ab:'.repeat(31)+'ab',ttl:30,
    copy:true,paste:true,print:false,drive:false,audio:true,microphone:true});
  const admin=fixture();admin.args.principal={...principal,role:'Admin'};admin.value.principal.role='Admin';
  Object.assign(admin.value.policy.redirection,{printing:true,drive:true});
  const adminLease=await createGatewaySessionPolicy(admin.args);
  assert.equal(adminLease.plan.print,true);assert.equal(adminLease.plan.drive,true);
});
test('untrusted missing SID non-Windows and denied principals cannot query a current inventory provider',async()=>{
  for(const change of [{sid:null},{sid:'name'},{sid:'S-1-5-21-1001\n'},{authType:'development'},{authType:'breakglass'},{role:'Reader'},{name:' user'},{name:'\ud800'}]){
    const f=fixture();await assert.rejects(createGatewaySessionPolicy({...f.args,principal:{...principal,...change}}));assert.equal(f.calls,0);
  }
});
test('SID role VM target policy inventory and eligibility drift revoke irreversibly',async()=>{
  const changes=[v=>{v.principal.sid='S-1-5-21-1001-2002-3003-1005';},v=>{v.principal.role='Admin';},v=>{v.principal.authType='development';},
    v=>{v.selection.clusterId='other';},v=>{v.selection.vmId='other';},v=>{v.selection.vmName='renamed';},v=>{v.selection.clusterName='renamed';},
    v=>{v.policy.enabled=false;},v=>{v.policy.allowOperator=false;},v=>{v.policy.tokenTtlSeconds=60;},v=>{v.policy.gatewayMode='external-linux';},
    v=>{v.policy.baseUrl='https://foreign';},v=>{v.policy.redirection.clipboardCopy=true;},v=>{v.eligible=false;},v=>{v.vmState='stopped';},
    v=>{v.inventoryIdentity='other-source';},v=>{v.target='10.20.30.41';},v=>{v.certificate='sha256:'+'cd:'.repeat(31)+'cd';}];
  for(const mutate of changes){
    const f=fixture(),lease=await createGatewaySessionPolicy(f.args);const old=structuredClone(f.value);mutate(f.value);
    await assert.rejects(lease.authorize(),{code:'GW_SESSION_POLICY_REVOKED'});assert.equal(lease.revoked,true);
    Object.assign(f.value,old);await assert.rejects(lease.authorize());assert.equal(f.calls,2);
  }
});
test('fresh SID proof cannot be replaced by a copied WebSocket handshake or a future timestamp',async()=>{
  for(const age of [30000,30001]){
    const f=fixture(),lease=await createGatewaySessionPolicy(f.args);f.advance(age);await assert.rejects(lease.authorize());assert.equal(lease.revoked,true);
  }
  const f=fixture(),lease=await createGatewaySessionPolicy(f.args);f.advance(9000);f.value.principal.observedAt=9000;await lease.authorize();
  f.value.principal.observedAt=9001;await assert.rejects(lease.authorize());
});
test('uncoerced booleans malformed provider values and extra policy claims cannot create a policy lease',async()=>{
  for(const mutate of [v=>{v.policy.allowOperator='true';},v=>{v.policy.redirection.audio='false';},v=>{v.policy.extra='claim';},v=>{v.selection.target='injected';},
    v=>{v.policy.tokenTtlSeconds='30';},v=>{v.principal.observedAt=NaN;},v=>{v.target='10.20.30.40/path';},v=>{v.eligible='true';},v=>{delete v.certificate;},v=>{v.certificate='SHA256:'+'AB:'.repeat(31)+'AB';},v=>{v.certificate='sha256:'+'ab:'.repeat(31)+'ab'+','+'sha256:'+'ab:'.repeat(31)+'ab';}]){
    const f=fixture();mutate(f.value);await assert.rejects(createGatewaySessionPolicy(f.args),{code:'GW_SESSION_POLICY_REVOKED'});
  }
});
test('provider exceptions deadlines clock reversal and concurrent revoke cannot return authorization',async()=>{
  for(const mode of ['failure','late','reversal','revoked']){
    const f=fixture();f.advance(10);f.value.principal.observedAt=10;const lease=await createGatewaySessionPolicy(f.args);
    f.options.read=async()=>{if(mode==='failure')throw new Error('SYNTHETIC_PRIVATE');if(mode==='late')f.advance(5010);if(mode==='reversal')f.advance(9);if(mode==='revoked')lease.revoke();};
    await assert.rejects(lease.authorize(),error=>error.code==='GW_SESSION_POLICY_REVOKED' && !error.message.includes('PRIVATE'));assert.equal(lease.revoked,true);
  }
});
test('same SID proof and reordered policy records preserve permission but cannot change the selected username',async()=>{
  const f=fixture(),lease=await createGatewaySessionPolicy(f.args);
  f.value.principal.name='test\\USER';f.value.policy=Object.fromEntries(Object.entries(f.value.policy).reverse());
  f.value.policy.redirection=Object.fromEntries(Object.entries(f.value.policy.redirection).reverse());
  await lease.authorize();assert.equal(lease.plan.user,principal.name);
});

test('final publication rechecks the original read deadline and the actual IIS proof age',async()=>{
  for(const [start,end] of [[0,5000],[29000,30000]]){
    const f=fixture();f.advance(start);let armed=false,reads=0;
    f.options.read=async()=>{armed=true;};f.options.onNow=time=>armed && ++reads>=2?end:time;
    await assert.rejects(createGatewaySessionPolicy(f.args),{code:'GW_SESSION_POLICY_REVOKED'});assert.equal(reads,2);
  }
});
