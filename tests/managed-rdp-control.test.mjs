// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {canonicalManagedPublicationPath,expectedManagedPublicationPath} from './fixtures/managed-publication.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createManagedDesktopIssueOwner,signOffManagedDesktops} from '../public/managed-rdp-control.js';
import {createAccountSession} from '../public/account-menu.js';
const id='33333333-3333-4333-8333-333333333333';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
function fixture(){
  const calls=[],timers=new Map(),options={};let next=0,clock=0;
  const result={id,clusterId:'cluster',vmId:'vm',state:'ACTIVE'};
  const fetchRequest=async(path,settings)=>{
    path=canonicalManagedPublicationPath(path);
    calls.push({path,settings});assert.equal(settings.credentials,'same-origin');assert.equal(settings.redirect,'error');assert.equal(settings.cache,'no-store');
    if(options.fetch)await options.fetch(path,settings);
    return {ok:true,body:{getReader(){let sent=false;return {async read(){if(sent)return {done:true};sent=true;if(options.read)await options.read(path);return {done:false,value:new TextEncoder().encode(JSON.stringify(path.endsWith('/sessions')?result:options.cleanup??{closed:true}))};},releaseLock(){},async cancel(){}};}}};
  };
  const dependencies={fetchRequest,now:()=>clock,schedule:callback=>{const key=++next;timers.set(key,callback);return key;},cancel:key=>{timers.delete(key);options.cancel?.();}};
  const owner=createManagedDesktopIssueOwner({clusterId:'cluster',vmId:'vm',...dependencies});
  return {owner,calls,timers,options,result,dependencies,advance:value=>{clock=value;}};
}
test('managed issue owner is inert roots the exact accepted receipt and memoizes fixed authenticated cleanup',async()=>{
  const f=fixture();assert.deepEqual(f.calls,[]);assert.equal(f.owner.sessionId,null);const value=await f.owner.issue();assert.equal(value.id,id);assert.equal(f.owner.sessionId,id);
  const first=f.owner.close();assert.equal(f.owner.close(),first);await first;assert.equal(f.calls.length,2);assert.equal(f.calls[1].path,`/api/managed-rdp/sessions/${id}/end`);assert.equal(f.calls[1].settings.keepalive,true);
  await assert.rejects(f.owner.issue());
});
test('sign-off during receipt decoding cannot hide its UUID from cleanup or use a locally signed-off forward gate',async()=>{
  const f=fixture(),account=createAccountSession(()=>null);f.options.read=async path=>{if(path.endsWith('/sessions'))account.signOff();};
  await f.owner.issue();assert.equal(account.signedOff(),true);assert.throws(()=>account.capture());await f.owner.close();
  assert.equal(f.calls.at(-1).path,`/api/managed-rdp/sessions/${id}/end`);
  await signOffManagedDesktops(f.dependencies);assert.equal(f.calls.at(-1).path,'/api/managed-rdp/signoff');
});
test('abandoned issuance retains a late accepted receipt and closes it once before rejecting publication',async()=>{
  const f=fixture(),wait=deferred();f.options.fetch=path=>path.endsWith('/sessions')?wait.promise:Promise.resolve();
  const work=f.owner.issue(),rejection=assert.rejects(work);await tick();await f.owner.close();wait.resolve();await rejection;await tick();
  assert.equal(f.owner.sessionId,id);assert.equal(f.calls.filter(call=>call.path.endsWith('/end')).length,1);
});
test('expired public issuance still owns an ignored-abort late reply solely for exact cleanup',async()=>{
  const f=fixture(),wait=deferred();f.options.fetch=path=>path.endsWith('/sessions')?wait.promise:Promise.resolve();
  const work=f.owner.issue(),rejection=assert.rejects(work);await tick();[...f.timers.values()][0]();await rejection;
  assert.equal(f.owner.sessionId,null);wait.resolve();await tick();await tick();assert.equal(f.owner.sessionId,id);
  assert.equal(f.calls.filter(call=>call.path.endsWith('/end')).length,1);
});
test('browser can receive a successful slow launch after five seconds',async()=>{
  const f=fixture();f.options.read=async()=>f.advance(7000);
  assert.equal((await f.owner.issue()).id,id);assert.equal(f.calls.length,1);
});
test('late result publication after clock expiry or cleanup rejects but retains the accepted ID and independent cleanup',async()=>{
  for(const stage of ['response','timer-cleanup']){
    const f=fixture();let armed=false;
    if(stage==='response')f.options.read=async path=>{if(path.endsWith('/sessions')){f.advance(10000);armed=true;}};
    else{f.options.read=async path=>{if(path.endsWith('/sessions'))armed=true;};f.options.cancel=()=>{if(armed){f.advance(10000);armed=false;}};}
    await assert.rejects(f.owner.issue());assert.equal(f.owner.sessionId,id);assert.equal(f.calls.filter(call=>call.path.endsWith('/end')).length,1);
  }
});
test('malformed cleanup replies and cleanup failure remain rejected without implicit replay or a false backend-closed claim',async()=>{
  const f=fixture();await f.owner.issue();f.options.cleanup={closed:false};const work=f.owner.close();await assert.rejects(work);assert.equal(f.owner.close(),work);
  assert.equal(f.calls.filter(call=>call.path.endsWith('/end')).length,1);await assert.rejects(signOffManagedDesktops(f.dependencies));
});
