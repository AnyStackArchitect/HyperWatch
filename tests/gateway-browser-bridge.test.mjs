// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createGatewayBrowserBridge} from '../src/gateway-browser-bridge.mjs';
const id='33333333-3333-4333-8333-333333333333';
const uuid='0.,36.44444444-4444-4444-8444-444444444444;';
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(){
  let clock=0,revoked=false,callbacks,resource;const effects=[],options={};
  const live=()=>{if(revoked)throw new Error('REVOKED');};
  const upstream={async connect(remaining,fence){effects.push(['connect',remaining]);fence();if(options.connect)await options.connect();},
    async send(data,remaining,fence){effects.push(['send',data,remaining]);if(options.send)await options.send();live();fence();},
    deny(){effects.push(['deny']);if(options.recursive)callbacks.onFailure();},async close(){effects.push(['close']);if(options.close)await options.close();}};
  const registry={
    ownTunnel(context,session,owner){assert.equal(session,id);resource=owner;effects.push(['owned']);return {assertLive:live,assertFresh(){live();if(options.stale)throw new Error('PAUSED');},clock:()=>clock,pausedMilliseconds:()=>0,async authorize(){live();effects.push(['lease-auth']);},revoke(){revoked=true;effects.push(['revoke']);}};},
    createUpstream(context,session,value){assert.ok(resource);callbacks=value;effects.push(['upstream']);return upstream;},
    async authorize(context){effects.push(['auth',context]);if(context==='foreign')throw new Error('FOREIGN');if(options.auth)await options.auth(context);live();},
  };
  const bridge=createGatewayBrowserBridge({registry,request:'initial',sessionId:id});
  return {bridge,options,effects,upstream,advance(value){clock=value;},async receive(text){await callbacks.onMessage(text,()=>live());},get resource(){return resource;}};
}

test('bridge roots inert custody before upstream and rewrites only the private initial tunnel UUID',async()=>{
  const f=fixture();assert.deepEqual(f.effects.map(value=>value[0]),['owned','upstream']);
  await f.bridge.connectHttp('owner');await f.receive(uuid.slice(0,5));await f.receive(uuid.slice(5)+'3.nop;');
  const batch=await f.bridge.read('owner',{ack:0});assert.equal(batch.sequence,1);assert.deepEqual(batch.messages,['0.,36.'+id+';3.nop;']);
  assert.deepEqual(Object.keys(batch),['sequence','messages']);assert.equal(JSON.stringify(batch).includes('44444444'),false);
  batch.assertOutput();f.advance(5000);assert.throws(()=>batch.assertOutput());await f.bridge.close();
});

test('HTTP read replay retains exactly one batch until an exact acknowledgement',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');await f.receive(uuid);
  const first=await f.bridge.read('owner',{ack:0});await f.receive('3.nop;');
  const repeated=await f.bridge.read('owner',{ack:0});assert.deepEqual(repeated,first);
  await assert.rejects(f.bridge.read('owner',{ack:99}));assert.equal(f.bridge.state,'HTTP');
  const second=await f.bridge.read('owner',{ack:1});assert.equal(second.sequence,2);assert.deepEqual(second.messages,['3.nop;']);
  const retry=await f.bridge.read('owner',{ack:1});assert.deepEqual(retry,second);assert.equal(f.bridge.bufferedBytes,6);await f.bridge.close();
});

test('concurrent pending HTTP reads share one result and every retry proves its own authority',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');const first=f.bridge.read('owner',{ack:0}),retry=f.bridge.read('retry',{ack:0});await tick();
  await assert.rejects(f.bridge.read('foreign',{ack:0}));await f.receive(uuid);const [a,b]=await Promise.all([first,retry]);assert.deepEqual(a,b);assert.equal(a.sequence,1);
  assert.ok(f.effects.some(value=>value[0]==='auth' && value[1]==='retry'));await f.bridge.close();
});

test('pending and cached HTTP writes never replay an effect and independently authenticate every retry',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');const wait=deferred();f.options.send=()=>wait.promise;
  const first=f.bridge.write('owner',{sequence:1,data:'3.nop;'});await tick();
  const retry=f.bridge.write('retry',{sequence:1,data:'3.nop;'});await tick();await assert.rejects(f.bridge.write('foreign',{sequence:1,data:'3.nop;'}));
  await assert.rejects(f.bridge.write('owner',{sequence:1,data:'4.nope;'}));assert.equal(f.bridge.state,'HTTP');
  wait.resolve();assert.deepEqual(await first,{accepted:1});assert.deepEqual(await retry,{accepted:1});
  assert.deepEqual(await f.bridge.write('cached',{sequence:1,data:'3.nop;'}),{accepted:1});assert.equal(f.effects.filter(value=>value[0]==='send').length,1);
  assert.ok(f.effects.some(value=>value[0]==='auth' && value[1]==='cached'));await f.bridge.close();
});

test('an HTTP request that runs out of time leaves its work and the session to the next one',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');const wait=deferred();f.options.send=()=>wait.promise;let left=5000;
  const late=assert.rejects(f.bridge.write('owner',{sequence:1,data:'3.nop;'},150,()=>left));await tick();left=0;await late;
  assert.equal(f.bridge.state,'HTTP');const again=f.bridge.write('owner',{sequence:1,data:'3.nop;'});await tick();wait.resolve();
  assert.deepEqual(await again,{accepted:1});assert.equal(f.effects.filter(value=>value[0]==='send').length,1);
  left=5000;const read=assert.rejects(f.bridge.read('owner',{ack:0},150,()=>left));await tick();left=0;await read;assert.equal(f.bridge.state,'HTTP');
  const next=f.bridge.read('owner',{ack:0});await f.receive(uuid);assert.equal((await next).sequence,1);
  // Too many at a time are only told to come back.
  const open=[1,2].map(()=>f.bridge.read('owner',{ack:1}));await assert.rejects(f.bridge.read('owner',{ack:1}),{busy:true});
  await f.receive('3.nop;');assert.deepEqual((await Promise.all(open)).map(value=>value.sequence),[2,2]);
  // While the session is paused, nothing is handed out.
  f.options.stale=true;await assert.rejects(f.bridge.read('owner',{ack:1}),{busy:true});f.options.stale=false;
  assert.deepEqual((await f.bridge.read('owner',{ack:1})).messages,['3.nop;']);await f.bridge.close();
});
test('mutable HTTP input cannot replace the already validated sequence or payload across authorization',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');const wait=deferred();f.options.auth=()=>wait.promise;
  const value={sequence:1,data:'3.nop;'},writing=f.bridge.write('owner',value);value.sequence=99;value.data='PRIVATE_CHANGED';wait.resolve();
  assert.deepEqual(await writing,{accepted:1});assert.equal(f.effects.find(value=>value[0]==='send')[1],'3.nop;');await f.bridge.close();
});

test('lost or late write completion latches the bridge and cannot issue a replacement write',async()=>{
  for(const mode of ['failure','late']){
    const f=fixture();await f.bridge.connectHttp('owner');f.options.send=async()=>{if(mode==='failure')throw new Error('UNKNOWN_EFFECT');f.advance(5000);};
    await assert.rejects(f.bridge.write('owner',{sequence:1,data:'3.nop;'}));assert.equal(f.bridge.state,'HOLD');
    await assert.rejects(f.bridge.write('owner',{sequence:1,data:'3.nop;'}));assert.equal(f.effects.filter(value=>value[0]==='send').length,1);await f.bridge.close();
  }
});

test('recursive upstream denial cannot recurse through the retained bridge failure handler',async()=>{
  const f=fixture();f.options.recursive=true;await f.bridge.connectHttp('owner');f.bridge.deny();assert.equal(f.bridge.state,'HOLD');
  assert.equal(f.effects.filter(value=>value[0]==='deny').length,1);await f.bridge.close();
});

test('WebSocket forwarding uses the live private lease rather than rebasing the handshake HTTP proof',async()=>{
  const f=fixture(),messages=[];await f.bridge.connectWebSocket('owner',{async send(value,fence){fence();messages.push(value);},deny(){},async close(){}});
  await f.receive(uuid);f.advance(11000);await f.bridge.sendWebSocket('3.nop;');assert.ok(f.effects.some(value=>value[0]==='lease-auth'));
  assert.deepEqual(messages,['0.,36.'+id+';']);await assert.rejects(f.bridge.write('owner',{sequence:1,data:'3.nop;'}));await f.bridge.close();
});

test('oversized malformed protocol and excess HTTP writes are rejected without hidden upstream effects',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');
  for(const value of [{sequence:1,data:'x'.repeat(65537)},{sequence:0,data:''},{sequence:1,data:'\ud800'},{sequence:1,data:'',target:'foreign'}])await assert.rejects(f.bridge.write('owner',value));
  assert.equal(f.effects.filter(value=>value[0]==='send').length,0);await assert.rejects(f.receive('private-not-a-uuid'));await f.bridge.close();
});


test('a full startup buffer releases its pending producer onto WebSocket after the transition',async()=>{
  const f=fixture(),wait=deferred(),sent=[];f.options.connect=()=>wait.promise;
  const opening=f.bridge.connectWebSocket('owner',{async send(text,fence){fence();sent.push(text);},deny(){},async close(){}});await tick();
  await f.receive(uuid+'x'.repeat(65536-uuid.length));for(let i=0;i<3;i++)await f.receive('x'.repeat(65536));
  assert.equal(f.bridge.bufferedBytes,262144);let completed=false;
  const producer=f.receive('3.nop;').then(()=>{completed=true;});await tick();wait.resolve();await opening;await tick();
  assert.equal(completed,true);assert.equal(f.bridge.state,'WEBSOCKET');assert.equal(f.bridge.bufferedBytes,0);assert.equal(sent.length,5);assert.equal(sent.at(-1),'3.nop;');
  await producer;await f.bridge.close();
});

test('HTTP operation parent budgets include earlier parsing and authorization before any private send',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');f.options.auth=async()=>f.advance(1000);
  await assert.rejects(f.bridge.write('owner',{sequence:1,data:'3.nop;'},1000));
  assert.equal(f.effects.filter(value=>value[0]==='send').length,0);await f.bridge.close();
});


test('the original parent fence survives an outer HTTP result or browser frame budget',async()=>{
  const f=fixture();await f.bridge.connectHttp('owner');const result=await f.bridge.write('owner',{sequence:1,data:'3.nop;'},5000,()=>{if(f.options.expired)throw new Error('PARENT_EXPIRED');return 5000;});
  f.options.expired=true;assert.throws(result.assertOutput);await f.bridge.close();
  const g=fixture();await assert.rejects(g.bridge.connectHttp('owner',5000,()=>{throw new Error('EXPIRED_BEFORE_CONNECT');}));
  assert.equal(g.effects.filter(value=>value[0]==='connect').length,0);await g.bridge.close();
});
