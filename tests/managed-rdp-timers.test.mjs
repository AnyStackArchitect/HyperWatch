// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createManagedRdpTimers} from '../public/managed-rdp-timers.js';

// The actual worker file, with timers that the test fires.
function fixture({broken=null}={}){
  const page=new Map(),background=new Map(),calls=[],sent=[];let next=0,started=null;
  const set=timers=>(callback,delay,...values)=>{const id=++next;timers.set(id,{callback:()=>callback(...values),delay});return id;},clear=timers=>id=>timers.delete(id);
  class WorkerType{
    constructor(url){
      if(broken==='constructor')throw new Error('refused');started=url;const self={postMessage:data=>this.onmessage({data})};
      if(broken!=='silent')vm.runInNewContext(fs.readFileSync(url,'utf8'),{self,setTimeout:set(background),clearTimeout:clear(background),AbortSignal,fetch:(url,settings)=>new Promise((resolve,reject)=>sent.push({url,settings,resolve,reject}))});this.self=self;
    }
    postMessage(data){if(broken==='message')throw new Error('gone');this.self.onmessage?.({data});}
  }
  const timers=createManagedRdpTimers({WorkerType,setTimer:set(page),clearTimer:clear(page)});
  const fire=from=>{const [id,item]=from.entries().next().value;from.delete(id);item.callback();};
  return {timers,page,background,calls,sent,fire,get started(){return started;}};
}

test('a timer of an open desktop fires once, from the worker or the page, whichever is first',()=>{
  for(const first of ['background','page']){
    const f=fixture();f.timers.schedule(()=>f.calls.push(first),3000);
    assert.match(String(f.started),/\/public\/managed-rdp-timer-worker\.js$/);assert.deepEqual([f.page,f.background].map(timers=>[...timers.values()].map(item=>item.delay)),[[3000],[3000]]);
    f.fire(f[first]);assert.deepEqual(f.calls,[first]);assert.equal(f.page.size+f.background.size,0);
  }
});
test('a cancelled timer never fires and a finished one can be cancelled again',()=>{
  const f=fixture(),id=f.timers.schedule(()=>f.calls.push('cancelled'),1000),other=f.timers.schedule(()=>f.calls.push('other'),1000);
  f.timers.cancel(id);assert.equal(f.page.size,1);assert.equal(f.background.size,1);f.fire(f.background);assert.deepEqual(f.calls,['other']);
  for(const value of [id,other,null,undefined,99])f.timers.cancel(value);
  // A callback can start and cancel timers itself.
  const again=f.timers.schedule(()=>{f.timers.cancel(again);f.timers.schedule(()=>f.calls.push('again'),1);},1);f.fire(f.page);f.fire(f.background);assert.deepEqual(f.calls,['other','again']);
});
test('the worker reports while the page is late, never more than twice at a time, until the page ends it',async()=>{
  const f=fixture(),url='/app/api/managed-rdp/heartbeat',report='{"session":"own"}',delays=()=>[...f.background.values()].map(item=>item.delay),settle=()=>new Promise(resolve=>setImmediate(resolve));
  f.timers.reported(url,report);assert.deepEqual(delays(),[4000]);assert.equal(f.page.size,0);
  // The page is in time, so nothing is sent.
  f.timers.reported(url,report);assert.deepEqual(delays(),[4000]);assert.equal(f.sent.length,0);
  f.fire(f.background);f.fire(f.background);f.fire(f.background);assert.deepEqual(delays(),[3000]);assert.deepEqual(f.sent.map(item=>item.url),[url,url]);
  const {method,credentials,redirect,cache,headers,body,signal}=f.sent[0].settings;
  assert.deepEqual([method,credentials,redirect,cache,headers['content-type'],body],['POST','same-origin','error','no-store','application/json',report]);assert.equal(signal.aborted,false);
  f.sent[0].resolve(new Response('{}',{status:403}));f.sent[1].reject(new Error('gone'));await settle();await settle();
  f.fire(f.background);assert.equal(f.sent.length,3);assert.equal(f.sent[2].settings.body,report);
  // Other timers don't touch the reports, and the page takes over again.
  f.timers.cancel(f.timers.schedule(()=>{},1000));assert.deepEqual(delays(),[3000]);f.timers.reported(url,report);assert.deepEqual(delays(),[4000]);
  f.timers.reported(null);assert.equal(f.background.size,0);f.timers.reported(null);assert.equal(f.sent.length,3);
});
test('without a usable worker the timers of the page still work',()=>{
  for(const broken of ['constructor','message','silent']){
    const f=fixture({broken});f.timers.schedule(()=>f.calls.push(broken),500);f.timers.cancel(f.timers.schedule(()=>f.calls.push('cancelled'),500));
    f.timers.reported('/x');f.timers.reported(null);assert.equal(f.sent.length,0);
    assert.equal(f.background.size,0);f.fire(f.page);assert.deepEqual(f.calls,[broken]);assert.equal(f.page.size,0);
  }
});
