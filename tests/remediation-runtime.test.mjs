// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {handlers} from './helpers/remediation-client.mjs';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-remediation-runtime-'));
process.env.HYPERWATCH_DATA_DIR=dir;
process.env.HYPERWATCH_MAX_CONCURRENT_POLLS='1.5';
const hook=registerHooks({resolve(specifier,context,next){
  if(specifier==='./collector-service-client.mjs')return {url:new URL('./helpers/remediation-client.mjs',import.meta.url).href,shortCircuit:true};
  return next(specifier,context);
}});
const store=await import('../src/db.mjs');
const runtime=await import('../src/runtime.mjs');
hook.deregister();
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
const idle=()=>assert.deepEqual([runtime.getRuntimeStatus().collector.active,runtime.getRuntimeStatus().collector.queued],[0,0]);
const target=id=>{store.insertTarget({id,name:id,endpoint:id+'.invalid',targetType:'standalone',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});return store.getCluster(id);};
const sample=t=>({clusterId:t.id,clusterName:t.name,targetType:'standalone',collectedAt:new Date().toISOString(),nodes:[],vms:[],alerts:[],health:{score:100}});

test('target background polling reservations are scoped, nested, and preserve unknown data until released',async()=>{
  const one=target('reserved-background'),two=target('unreserved-background');
  store.db.prepare('UPDATE clusters SET last_error=? WHERE id=?').run('Known unavailable',one.id);
  const called=[];handlers.collectTarget=async t=>{called.push(t.id);return sample(t);};
  const first=runtime.pauseTargetBackgroundPolling(one.id),second=runtime.pauseTargetBackgroundPolling(one.id);
  try{
    await runtime.runCollectorSweep();
    assert.ok(called.includes(two.id));assert.equal(called.includes(one.id),false);
    assert.equal(store.getCluster(one.id).lastError,'Known unavailable');
    assert.equal(store.getCluster(one.id).lastAttemptAt,null);
    first();first();
    await runtime.runCollectorSweep();assert.equal(called.includes(one.id),false,'one holder must not release another');
    second();
    const next=runtime.pauseTargetBackgroundPolling(one.id);
    first();second();
    await runtime.runCollectorSweep();assert.equal(called.includes(one.id),false,'stale releases must not remove a new reservation');
    next();
    await runtime.runCollectorSweep();assert.ok(called.includes(one.id));
  }finally{first();second();store.deleteCluster(one.id);store.deleteCluster(two.id);}
});

test('semaphore reserves transferred capacity, FIFO, cancellation and idempotent release at limit one',async()=>{
  assert.equal(runtime.getRuntimeStatus().collector.maxConcurrent,1,'fractional configuration must not permit a second slot');
  const first=await runtime.acquireCollectorSlot();
  const order=[];
  const aborter=new AbortController();
  const cancelled=runtime.acquireCollectorSlot({signal:aborter.signal});
  const rejected=assert.rejects(cancelled,/cancel queued/);
  const second=runtime.acquireCollectorSlot().then(release=>{order.push('second');return release;});
  aborter.abort(new Error('cancel queued'));await rejected;
  first();first();
  const third=runtime.acquireCollectorSlot().then(release=>{order.push('third');return release;});
  assert.equal(runtime.getRuntimeStatus().collector.active,1);
  assert.equal(runtime.getRuntimeStatus().collector.queued,1);
  const releaseSecond=await second;assert.deepEqual(order,['second']);
  releaseSecond();const releaseThird=await third;releaseThird();idle();
  assert.deepEqual(order,['second','third']);
  for(let i=0;i<30;i++){
    const holder=await runtime.acquireCollectorSlot();
    const queue=Array.from({length:8},(_,j)=>runtime.acquireCollectorSlot().then(release=>{order.push(j);release();}));
    holder();await Promise.all(queue);
    assert.deepEqual(order.slice(-8),[0,1,2,3,4,5,6,7]);idle();
  }
  const aborted=new AbortController();aborted.abort(new Error('already cancelled'));
  await assert.rejects(runtime.acquireCollectorSlot({signal:aborted.signal}),/already cancelled/);idle();
});

test('read immediately after acquisition fails without leaking slot, queued work continues',async()=>{
  const bad=target('read-fault'),good=target('read-success');
  const original=store.db.prepare.bind(store.db);let fail=true;
  store.db.prepare=function(sql){
    if(fail && sql==='SELECT * FROM clusters WHERE id=?'){fail=false;throw new Error('injected SQLite read failure');}
    return original(sql);
  };
  handlers.collectTarget=async t=>sample(t);
  try{
    const failing=runtime.pollOne(bad),queued=runtime.pollOne(good);
    await assert.rejects(failing,/SQLite read failure/);
    assert.equal((await queued).clusterId,good.id);idle();
  }finally{store.db.prepare=original;}
});

test('queued cancellation, cancellation after acquisition, deletion and dependency failure all release slots',async()=>{
  const one=target('held'),two=target('cancelled'),three=target('next');
  const gate=deferred(),entered=deferred();
  handlers.collectTarget=async t=>{if(t.id===one.id){entered.resolve();await gate.promise;}return sample(t);};
  const running=runtime.pollOne(one);await entered.promise;
  const controller=new AbortController();const cancelled=runtime.pollOne(two,{signal:controller.signal});
  const rejected=assert.rejects(cancelled,/cancel/);controller.abort(new Error('cancel'));await rejected;
  const next=runtime.pollOne(three);gate.resolve();await Promise.all([running,next]);idle();
  const removed=target('removed');const holder=await runtime.acquireCollectorSlot();
  const pending=runtime.pollOne(removed);store.deleteCluster(removed.id);holder();assert.equal(await pending,null);idle();
  const active=target('active-cancel'),cancel=new AbortController(),gate2=deferred(),entered2=deferred();
  handlers.collectTarget=async t=>{entered2.resolve();await gate2.promise;return sample(t);};
  const abortActive=runtime.pollOne(active,{signal:cancel.signal});await entered2.promise;
  cancel.abort(new Error('cancel active'));gate2.resolve();await assert.rejects(abortActive,/cancel active/);
  assert.equal(store.getLatestSnapshot(active.id),undefined);idle();
  handlers.collectTarget=async()=>{throw new Error('collector dependency failed');};
  await assert.rejects(runtime.pollOne(active),/dependency failed/);idle();
});

test('sweeps await committed results and report zero, all-success, partial, all-failure and enumeration rejection',async()=>{
  for(const t of store.listTargets())store.deleteCluster(t.id);
  await runtime.runCollectorSweep();assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'skipped');
  const a=target('sweep-a'),b=target('sweep-b'),gate=deferred();
  handlers.collectTarget=async t=>{await gate.promise;return sample(t);};
  const run=runtime.runCollectorSweep();
  await Promise.resolve();assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'running');
  assert.equal(runtime.getRuntimeStatus().collectorSweep.completedAt,null);
  gate.resolve();await run;
  assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'succeeded');
  const reset=()=>store.db.exec('UPDATE clusters SET last_attempt_at=NULL,last_poll_at=NULL');
  reset();handlers.collectTarget=async t=>{if(t.id===b.id)throw new Error('poll fail');return sample(t);};
  await runtime.runCollectorSweep();assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'partial-failure');
  assert.equal(runtime.getRuntimeStatus().collectorSweep.failed,1);
  reset();handlers.collectTarget=async()=>{throw new Error('all fail');};
  await runtime.runCollectorSweep();assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'failed');
  assert.equal(runtime.getRuntimeStatus().collectorSweep.failed,2);idle();
  const original=store.db.prepare.bind(store.db);
  store.db.prepare=()=>{throw new Error('enumeration rejected');};
  try{await assert.rejects(runtime.runCollectorSweep(),/enumeration rejected/);}
  finally{store.db.prepare=original;}
  assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'failed');
  runtime.setCollectionPause('test pause');await runtime.runCollectorSweep();runtime.clearCollectionPause('test pause');
  assert.equal(runtime.getRuntimeStatus().collectorSweep.status,'skipped');
  assert.ok(a.id);
});

test('a slow sweep does not suppress newly due targets or another interval for a completed target',async()=>{
  for(const t of store.listTargets())store.deleteCluster(t.id);
  const fast=target('due-fast'),slow=target('due-slow'),gate=deferred(),entered=deferred();
  const calls=[];
  handlers.collectTarget=async t=>{calls.push(t.id);if(t.id===slow.id){entered.resolve();await gate.promise;}return sample(t);};
  const first=runtime.runCollectorSweep();await entered.promise;
  assert.ok(store.getCluster(fast.id).lastSuccessfulPollAt);
  store.db.prepare('UPDATE clusters SET last_attempt_at=? WHERE id=?').run(new Date(Date.now()-120000).toISOString(),fast.id);
  const added=target('newly-due');
  const second=runtime.runCollectorSweep();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(runtime.getRuntimeStatus().collector.queued,2);
  assert.equal(runtime.getRuntimeStatus().collectorSweep.total,3);
  gate.resolve();await Promise.all([first,second]);
  assert.equal(calls.filter(id=>id===fast.id).length,2);
  assert.equal(calls.filter(id=>id===slow.id).length,1);
  assert.ok(calls.includes(added.id));idle();
});

test('standalone identity binding cannot relabel a poll after a concurrent revision change',async()=>{
  const t=target('stale-standalone'),gate=deferred(),entered=deferred();
  store.ensureTargetStableIdentity(t.id,'11111111-2222-3333-4444-555555555555');
  const original=store.getCluster(t.id);
  handlers.collectTarget=async captured=>{entered.resolve();await gate.promise;return {...sample(captured),stableIdentity:original.stableIdentity,
    collection:{configurationRevision:captured.configurationRevision}};};
  const poll=runtime.pollOne(original);await entered.promise;
  store.updateTargetConfiguration(t.id,{...original,name:'Changed while collecting'});
  gate.resolve();assert.equal(await poll,null);
  assert.equal(store.getLatestSnapshot(t.id),undefined);idle();
});

test('multiple slots never exceed configured limit despite failures and arriving work',async()=>{
  process.env.HYPERWATCH_MAX_CONCURRENT_POLLS='3';
  const multiple=await import('../src/runtime.mjs?multiple-slots');
  let active=0,peak=0;const completions=[];
  await Promise.all(Array.from({length:40},async(_,index)=>{
    const release=await multiple.acquireCollectorSlot();active++;peak=Math.max(peak,active);
    try{await new Promise(resolve=>setImmediate(resolve));if(index%4===0)throw new Error('fixture work failure');}
    catch{completions.push(index);}
    finally{active--;release();release();}
  }));
  assert.equal(peak,3);assert.equal(completions.length,10);
  assert.equal(multiple.getRuntimeStatus().collector.active,0);assert.equal(multiple.getRuntimeStatus().collector.queued,0);
});
