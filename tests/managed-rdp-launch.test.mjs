// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {canonicalManagedPublicationPath,expectedManagedPublicationPath} from './fixtures/managed-publication.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {launchManagedDesktop} from '../public/managed-rdp-launch.js';
const id='33333333-3333-4333-8333-333333333333';
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
function fixture(){
  const calls=[],options={},controller=new AbortController();let current=true;
  const api=async(path,settings)=>{
    calls.push({path,settings});if(options.call)await options.call(path);
    if(path.endsWith('/browser'))return {ready:true};
    if(path.endsWith('/end'))return {closed:true};
    return {id,clusterId:'cluster',vmId:'vm',state:'ACTIVE',...options.result};
  };
  const run=()=>launchManagedDesktop({api,clusterId:'cluster',vmId:'vm',signal:controller.signal,assertCurrent(){if(!current)throw Object.assign(new Error('stale'),{name:'StaleUiOperation'});},locks:options.locks,fetchRequest:async(path,settings)=>new Response(JSON.stringify(await api(canonicalManagedPublicationPath(path),settings)))});
  return {calls,options,controller,run,stale(){current=false;}};
}
test('managed launch uses fixed Core routes stable inventory IDs and a constructed opaque fragment without a caller redirect',async()=>{
  const f=fixture();f.options.result={launchUrl:'https://evil.test/PRIVATE_TOKEN'};
  const result=await f.run();assert.deepEqual(result,{sessionId:id,launchUrl:expectedManagedPublicationPath('/managed-rdp.html#session='+id)});
  assert.deepEqual(f.calls.map(call=>call.path),['/api/managed-rdp/browser','/api/managed-rdp/sessions']);
  assert.deepEqual(JSON.parse(f.calls[1].settings.body),{clusterId:'cluster',vmId:'vm'});assert.notEqual(f.calls[1].settings.signal,f.controller.signal); // receipt ownership survives the local forward abort
});
test('late accepted launch after abort or identity change closes the exact session before rejecting without navigation',async()=>{
  for(const mode of ['abort','stale']){
    const f=fixture(),wait=deferred(),entered=deferred();f.options.call=async path=>{if(path.endsWith('/sessions')){entered.resolve();await wait.promise;}};
    const work=f.run(),rejection=assert.rejects(work);await entered.promise;if(mode==='abort')f.controller.abort();else f.stale();wait.resolve();await rejection;
    assert.equal(f.calls.at(-1).path,`/api/managed-rdp/sessions/${id}/end`);assert.ok(f.calls.at(-1).settings.signal instanceof AbortSignal);assert.notEqual(f.calls.at(-1).settings.signal,f.controller.signal);
  }
});
test('invalid returned selection or state never opens a viewer and still owns exact accepted session cleanup',async()=>{
  for(const result of [{clusterId:'foreign'},{vmId:'foreign'},{state:'HOLD'}]){
    const f=fixture();f.options.result=result;await assert.rejects(f.run(),{message:'Managed desktop launch failed.'});assert.equal(f.calls.at(-1).path.endsWith('/end'),true);
  }
  const f=fixture();f.options.result={id:'../../token'};await assert.rejects(f.run());assert.equal(f.calls.length,2);
});
test('cross-tab cookie bootstrap lock covers the protected browser response before session launch',async()=>{
  const f=fixture(),order=[];f.options.locks={async request(name,settings,operation){order.push('lock');assert.equal(name,'hyperwatch-managed-browser');assert.equal(settings.signal,f.controller.signal);await operation();order.push('unlock');}};
  f.options.call=async path=>order.push(path.endsWith('/browser')?'browser':'session');await f.run();assert.deepEqual(order,['lock','browser','unlock','session']);
});
test('already cancelled or obsolete views cannot bootstrap cookies or issue a native session',async()=>{
  for(const mode of ['abort','stale']){const f=fixture();if(mode==='abort')f.controller.abort();else f.stale();await assert.rejects(f.run());assert.deepEqual(f.calls,[]);}
});
test('a server that is too busy is named as the reason, while any other refusal stays a general failure',async()=>{
  for(const [status,message] of [[429,'The server is too busy to open another remote desktop. Try again in a moment, or close one first.'],[403,'Managed desktop launch failed.'],[503,'Managed desktop launch failed.']]){
    const calls=[],body={getReader(){throw new Error('PRIVATE_BODY');}};
    const work=launchManagedDesktop({api:async()=>({ready:true}),clusterId:'cluster',vmId:'vm',signal:new AbortController().signal,assertCurrent(){},locks:null,
      fetchRequest:async path=>{calls.push(canonicalManagedPublicationPath(path));return {ok:false,status,body};}});
    await assert.rejects(work,{message});assert.deepEqual(calls,['/api/managed-rdp/sessions']);
  }
});
