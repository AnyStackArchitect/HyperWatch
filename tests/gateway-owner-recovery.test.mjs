// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createGatewayOwnerRecovery} from '../src/gateway-owner-recovery.mjs';
const source={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};
const owner=(core='c',epoch='d')=>({...source,coreNonce:core.repeat(64),helperEpoch:epoch.repeat(64)});
const ok=result=>({ok:true,result});
const closed=identity=>ok({owner:identity,result:{closed:true}});
const rejects=work=>assert.rejects(work,{code:'GW_OWNER_RECOVERY_REJECTED'});
const tick=()=>new Promise(resolve=>setImmediate(resolve));

test('construction is inert and Describe captures immutable exact source identity without health claims',async()=>{
  let calls=0;const raw=owner(),api=createGatewayOwnerRecovery(source,{call:async(service,operation,payload,options)=>{
    calls++;assert.equal(service,'helper');assert.equal(operation,'GatewayRuntimeDescribe');assert.deepEqual(payload,{...source,coreNonce:null});assert.ok(options.timeoutMs<=5000);return ok({owner:raw});
  }});assert.equal(calls,0);assert.equal(api.pendingCount,0);
  const selected=await api.describe();assert.ok(Object.isFrozen(selected));raw.coreNonce='f'.repeat(64);assert.equal(selected.coreNonce,'c'.repeat(64));assert.equal(calls,1);
});

test('reconciliation never substitutes replacement B for exact old A or explicit absence',async()=>{
  const a=owner(),b=owner('e','f'),seen=[];let current=a;
  const api=createGatewayOwnerRecovery(source,{call:async(service,operation,payload)=>{
    seen.push({operation,payload});if(operation==='GatewayRuntimeDescribe')return ok({owner:current});
    if(JSON.stringify(payload.owner)!==JSON.stringify(current))throw new Error('old target unknown; private detail');return closed(current);
  }});
  const selected=await api.describe();current=b;await rejects(api.reconcile(selected));assert.equal(seen.length,2);assert.deepEqual(seen[1].payload.owner,a);
  current=null;const absent=await api.describe();current=b;await rejects(api.reconcile(absent));assert.equal(seen.length,4);assert.equal(seen[3].payload.owner,null);
  await rejects(api.recover(null));await rejects(api.close(null));assert.equal(seen.length,4);
});

test('matching exact cleanup receipt succeeds while stale epoch source result and extra fields reject',async()=>{
  for(const method of ['close','recover','reconcile']){
    const a=owner(),seen=[];const api=createGatewayOwnerRecovery(source,{call:async(service,operation,payload)=>{seen.push(payload);return closed(a);}});
    const result=await api[method](a);assert.deepEqual(result,{owner:a,result:{closed:true}});assert.ok(Object.isFrozen(result));assert.ok(Object.isFrozen(result.result));assert.deepEqual(seen[0].owner,a);
  }
  for(const raw of [closed(owner('e')),closed(owner('c','e')),closed({...owner(),sourceTree:'f'.repeat(40)}),ok({owner:owner(),result:{closed:false}}),ok({owner:owner(),result:{closed:true,extra:1}}),ok({owner:null,result:{closed:true}}),ok({owner:owner()})]){
    let calls=0;const api=createGatewayOwnerRecovery(source,{call:async()=>{calls++;return raw;}});await rejects(api.reconcile(owner()));assert.equal(calls,1);
  }
  const api=createGatewayOwnerRecovery(source,{call:async()=>closed(null)});assert.deepEqual(await api.reconcile(null),{owner:null,result:{closed:true}});
});

test('Describe own-nonce filtering rejects mismatches and incomplete identity rather than reporting absence',async()=>{
  for(const value of [owner('e'),{...owner(),sourceCommit:'f'.repeat(40)},{...owner(),helperEpoch:''},undefined]){
    const api=createGatewayOwnerRecovery(source,{call:async()=>ok({owner:value})});await rejects(api.describe('c'.repeat(64)));
  }
  let calls=0;const api=createGatewayOwnerRecovery(source,{call:async()=>{calls++;return ok({owner:null});}});
  await rejects(api.describe('C'.repeat(64)));assert.equal(calls,0);assert.equal(await api.describe('c'.repeat(64)),null);
});

test('uncertain cleanup does not trigger Describe replay or invent a closed receipt across restart',async()=>{
  let calls=0;const api=createGatewayOwnerRecovery(source,{call:async()=>{calls++;throw new Error('password-like private fixture error');}});
  await assert.rejects(api.recover(owner()),error=>error.code==='GW_OWNER_RECOVERY_REJECTED' && !error.message.includes('private'));assert.equal(calls,1);
  const restarted=createGatewayOwnerRecovery(source,{call:async(service,operation,payload)=>{assert.deepEqual(payload.owner,owner());throw new Error('unknown exact owner after restart');}});
  await rejects(restarted.reconcile(JSON.parse(JSON.stringify(owner()))));assert.equal(calls,1);
});

test('timed-out underlying IPC remains retained until its actual late settlement without replay',async()=>{
  let settle,calls=0;const api=createGatewayOwnerRecovery(source,{call:()=>{calls++;return new Promise(resolve=>{settle=resolve;});}});
  await rejects(api.reconcile(owner(),100));assert.equal(calls,1);assert.equal(api.pendingCount,1);
  settle(closed(owner()));await tick();assert.equal(api.pendingCount,0);assert.equal(calls,1);
});

test('original deadline and monotonic rollback reject late receipts even with successful native metadata',async()=>{
  for(const time of [5001,-1]){let clock=0;const api=createGatewayOwnerRecovery(source,{now:()=>clock,call:async()=>{clock=time;return ok({owner:owner()});}});await rejects(api.describe());}
  let calls=0;const api=createGatewayOwnerRecovery(source,{call:async()=>{calls++;return ok({owner:null});}});
  await rejects(api.describe(null,5001));await rejects(api.reconcile(owner(),660001));assert.equal(calls,0);
});

test('actual service envelope accepted and malformed or indeterminate success cannot certify cleanup',async()=>{
  const result={owner:owner(),result:{closed:true}},envelope={protocolVersion:1,packageVersion:'1.3.9',requestId:'11111111-1111-4111-8111-111111111111',ok:true,result};
  assert.deepEqual(await createGatewayOwnerRecovery(source,{call:async()=>envelope}).recover(owner()),result);
  for(const raw of [{...envelope,packageVersion:'1.3.5'},{...envelope,protocolVersion:2},{...envelope,requestId:'x'},{...envelope,outcomeIndeterminate:true},{ok:false,result},{ok:true,result,extra:true}])await rejects(createGatewayOwnerRecovery(source,{call:async()=>raw}).recover(owner()));
});

test('unknown pending IPC has bounded capacity and settles without losing owned work',async()=>{
  const releases=[];let calls=0;const api=createGatewayOwnerRecovery(source,{call:()=>{calls++;return new Promise(resolve=>releases.push(resolve));}});
  const operations=Array.from({length:64},()=>api.describe()),settled=Promise.allSettled(operations);
  await rejects(api.describe());await tick();assert.equal(calls,64);assert.equal(api.pendingCount,64);
  for(const release of releases)release(ok({owner:null}));const results=await settled;
  assert.ok(results.every(result=>result.status==='fulfilled' && result.value===null));assert.equal(api.pendingCount,0);
});

test('malformed selectors and accessor-bearing source reject before IPC or property getter execution',async()=>{
  let calls=0,getters=0;const api=createGatewayOwnerRecovery(source,{call:async()=>{calls++;return closed(owner());}});
  for(const target of [undefined,{},[],{...owner(),extra:1},{...owner(),helperEpoch:'D'.repeat(64)}])await rejects(api.reconcile(target));
  const accessor={...source};Object.defineProperty(accessor,'sourceTree',{enumerable:true,get(){getters++;return source.sourceTree;}});
  assert.throws(()=>createGatewayOwnerRecovery(accessor),{code:'GW_OWNER_RECOVERY_REJECTED'});assert.equal(getters,0);assert.equal(calls,0);
});

test('failed timer setup irreversibly denies queued IPC even if a later clock sample recovers',async()=>{
  for(const samples of [[0,NaN,0],[0,5001,0],[10,0,10]]){
    let calls=0,reads=0;const api=createGatewayOwnerRecovery(source,{now:()=>samples[Math.min(reads++,samples.length-1)],call:async()=>{calls++;return closed(owner());}});
    await rejects(api.recover(owner(),5000));await tick();assert.equal(calls,0);assert.equal(api.pendingCount,0);
  }
});
test('nested recovery preserves the parent absolute deadline and its own shorter operation maximum',async()=>{
  for(const [parent,late] of [[1000,1100],[660000,5001]]){
    let reads=0,calls=0;
    const api=createGatewayOwnerRecovery(source,{originalDeadline:()=>parent,now:()=>++reads===1?600:late,call:async()=>{calls++;return ok({owner:null});}});
    // The inner clock begins at600; neither a new local five-second clock nor
    // a larger parent allowance can excuse an expired applicable bound.
    if(parent===1000){await rejects(api.recover(owner(),5000));assert.equal(calls,0);}
    else{await rejects(api.describe(null,1000));assert.equal(calls,0);}
  }
});
