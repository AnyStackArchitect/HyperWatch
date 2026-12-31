// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {EventEmitter} from 'node:events';
import {createGatewayOwnerChannelClient} from '../src/gateway-owner-channel-client.mjs';
import {createGatewayCoreLifetimeChannel} from '../src/gateway-core-lifetime-channel.mjs';
const source={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};
const identity={...source,coreNonce:'c'.repeat(64),helperEpoch:'d'.repeat(64)};
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
function fixture(){
  const calls=[],events=[],options={clock:0},ack=deferred();let notify,live=false;
  const channel={coreNonce:identity.coreNonce,helperEpoch:identity.helperEpoch,
    start(){events.push('channel-start');return ack.promise.then(()=>{live=true;});},
    assertLive(){if(!live || options.channelDead)throw Error('FAKE_DEAD');options.onAssert?.();},
    deny(){live=false;events.push('deny');notify();},async close(){live=false;events.push('close');},
  };
  const client=createGatewayOwnerChannelClient(source,{
    now:()=>options.now?options.now():options.clock,lifetime:(build,settings)=>{assert.deepEqual(build,source);notify=settings.onLoss;if(options.earlyLoss)notify();return channel;},
    onLoss:()=>{events.push('loss');return options.onLoss?.();},
    call:async(service,operation,payload,limits)=>{
      calls.push({service,operation,payload,limits});events.push(operation);
      if(options.waitOperation===operation)await options.wait.promise;
      if(options.fail===operation)throw Error('FAKE_PRIVATE');
      if(operation==='GatewayRuntimeDescribe')return {ok:true,result:{owner:options.absent?null:identity}};
      const key=['GatewayRuntimeRecover','GatewayRuntimeReconcile'].includes(operation)?'closed':operation==='GatewayTransportValidate'?'validated':'retained';
      return {ok:true,result:{owner:operation==='GatewayRuntimeReconcile'?payload.owner:options.replyOwner??identity,result:{[key]:true}}};
    },
  });
  const invoke=(operation,payload={},timeoutMs=5000)=>client.call('helper',operation,payload,{timeoutMs});
  const open=()=>invoke('GatewayRuntimeOpen',source);
  return {client,channel,calls,events,options,ack,open,invoke,loss(){options.channelDead=true;notify();}};
}
test('owner channel pairs concurrent startup and exact authenticated identity before publishing live',async()=>{
  const f=fixture();assert.equal(f.events.length,0);const work=f.open();await Promise.resolve();
  assert.equal(f.client.state,'OPENING');assert.deepEqual(f.events.slice(0,2),['channel-start','GatewayRuntimeOpen']);
  assert.deepEqual(f.calls[0].payload,{...source,coreNonce:identity.coreNonce});
  await assert.rejects(f.invoke('GatewayRuntimeStart'));f.ack.resolve();await assert.rejects(work);
  await f.invoke('GatewayRuntimeRecover');assert.equal(f.client.state,'CLOSED');
  const g=fixture();const opening=g.open();g.ack.resolve();assert.deepEqual(await opening,{ok:true,result:{retained:true}});
  assert.equal(g.client.state,'LIVE');g.client.assertLive();await g.invoke('GatewayRuntimeStart');
  assert.deepEqual(g.calls[1].payload,{owner:identity});await g.invoke('GatewayRuntimeRecover');assert.equal(g.client.state,'CLOSED');
});
test('neither ACK nor response accepts a different epoch nonce or source',async()=>{
  for(const field of ['coreNonce','helperEpoch','sourceCommit','sourceTree']){
    const f=fixture();f.options.replyOwner={...identity,[field]:'e'.repeat(field.startsWith('source')?40:64)};
    const work=f.open();f.ack.resolve();await assert.rejects(work);assert.equal(f.client.state,'HOLD');
    f.options.replyOwner=null;await f.invoke('GatewayRuntimeRecover');assert.equal(f.client.state,'CLOSED');
  }
});
test('every forward reply retains exact owner and loss prevents subsequent IPC',async()=>{
  const f=fixture();const work=f.open();f.ack.resolve();await work;
  await f.invoke('GatewayTransportValidate',{grantId:'33333333-3333-4333-8333-333333333333'});
  assert.deepEqual(f.calls.at(-1).payload.owner,identity);f.loss();const before=f.calls.length;
  await assert.rejects(f.invoke('GatewayTransportIssue',{}));assert.equal(f.calls.length,before);assert.equal(f.client.state,'HOLD');
  await f.invoke('GatewayRuntimeRecover');assert.equal(f.calls.at(-1).operation,'GatewayRuntimeRecover');assert.deepEqual(f.calls.at(-1).payload,{...source,owner:identity});
});
test('failed or malformed forward response seals loss and cannot adopt another owner',async()=>{
  const f=fixture();const work=f.open();f.ack.resolve();await work;
  f.options.replyOwner={...identity,helperEpoch:'e'.repeat(64)};
  await assert.rejects(f.invoke('GatewayRuntimeInspect'));assert.equal(f.client.state,'HOLD');
  f.options.replyOwner=null;await f.invoke('GatewayRuntimeRecover');assert.deepEqual(f.calls.at(-1).payload.owner,identity);
});
test('lost opening reply reconciles only its captured Core nonce and explicit absence stays absence',async()=>{
  for(const absent of [false,true]){
    const f=fixture();f.options.fail='GatewayRuntimeOpen';const work=f.open();f.ack.resolve();await assert.rejects(work);
    f.options.fail=null;f.options.absent=absent;await f.invoke('GatewayRuntimeRecover');
    assert.equal(f.calls.filter(call=>call.operation==='GatewayRuntimeOpen').length,1);
    assert.deepEqual(f.calls.find(call=>call.operation==='GatewayRuntimeDescribe').payload,{...source,coreNonce:identity.coreNonce});
    assert.equal(f.calls.at(-1).operation,absent?'GatewayRuntimeReconcile':'GatewayRuntimeRecover');assert.deepEqual(f.calls.at(-1).payload.owner,absent?null:identity);
  }
});
test('original startup timeout retains unresolved IPC and cleanup cannot run around it',async()=>{
  const f=fixture();f.options.waitOperation='GatewayRuntimeOpen';f.options.wait=deferred();
  const work=f.invoke('GatewayRuntimeOpen',source,100);f.ack.resolve();await assert.rejects(work);assert.ok(f.client.pendingCount>=1);
  await assert.rejects(f.invoke('GatewayRuntimeRecover',{},100));assert.equal(f.calls.filter(call=>call.operation==='GatewayRuntimeDescribe').length,0);
  f.options.wait.resolve();await new Promise(resolve=>setImmediate(resolve));assert.equal(f.client.pendingCount,0);
  await f.invoke('GatewayRuntimeRecover');assert.equal(f.client.state,'CLOSED');
});
test('failed exact cleanup preserves captured selector for retry without another Describe',async()=>{
  const f=fixture();f.options.fail='GatewayRuntimeOpen';const work=f.open();f.ack.resolve();await assert.rejects(work);
  f.options.fail='GatewayRuntimeRecover';await assert.rejects(f.invoke('GatewayRuntimeRecover'));
  f.options.fail=null;await f.invoke('GatewayRuntimeRecover');assert.equal(f.calls.filter(call=>call.operation==='GatewayRuntimeDescribe').length,1);
  assert.equal(f.calls.filter(call=>call.operation==='GatewayRuntimeRecover').length,2);assert.equal(f.client.state,'CLOSED');
});
test('invalid initial payload has no channel or IPC side effects and does not consume the opening',async()=>{
  const f=fixture();await assert.rejects(f.invoke('GatewayRuntimeOpen',{...source,coreNonce:identity.coreNonce}));assert.equal(f.events.length,0);assert.equal(f.client.state,'NEW');
  const work=f.open();f.ack.resolve();await work;await f.invoke('GatewayRuntimeRecover');
});
test('an irreversible clock failure fences queued IPC even when later clock samples look valid',async()=>{
  for(const failure of [NaN,6000,-1]){
    const f=fixture();let reads=0;f.options.now=()=>++reads===5?failure:0;
    const work=f.open();f.ack.resolve();await assert.rejects(work);assert.equal(f.calls.length,0);assert.equal(f.client.state,'HOLD');
    f.options.now=null;f.options.clock=6000;await f.invoke('GatewayRuntimeRecover');assert.equal(f.client.state,'CLOSED');
  }
});
test('loss during inert channel construction cannot start a channel or send opening IPC',async()=>{
  const f=fixture();f.options.earlyLoss=true;await assert.rejects(f.open());
  assert.equal(f.events.includes('channel-start'),false);assert.equal(f.calls.length,0);assert.equal(f.client.state,'HOLD');
  await f.invoke('GatewayRuntimeRecover');assert.equal(f.client.state,'CLOSED');assert.equal(f.calls.length,0);assert.ok(f.events.includes('close'));
});
test('final publication clock cannot revive startup or forwarding after synchronous loss',async()=>{
  for(const opening of [true,false]){
    const f=fixture();if(!opening){const work=f.open();f.ack.resolve();await work;}
    let checks=0,armed=false;f.options.onAssert=()=>{if(++checks===(opening?1:2))armed=true;};
    f.options.now=()=>{if(armed){armed=false;f.loss();}return 0;};
    const work=opening?f.open():f.invoke('GatewayRuntimeInspect');if(opening)f.ack.resolve();
    await assert.rejects(work);assert.equal(f.client.state,'HOLD');assert.throws(()=>f.client.assertLive());
    f.options.now=null;await f.invoke('GatewayRuntimeRecover');
  }
});
test('entry clock failure is irreversible even when a later request repairs its samples',async()=>{
  const f=fixture();const work=f.open();f.ack.resolve();await work;f.options.clock=NaN;
  await assert.rejects(f.invoke('GatewayRuntimeInspect'));f.options.clock=0;assert.throws(()=>f.client.assertLive());assert.equal(f.client.state,'HOLD');await f.invoke('GatewayRuntimeRecover');
});
test('a proven closed acknowledgement is idempotent without fresh IPC or retargeting',async()=>{
  const f=fixture();const work=f.open();f.ack.resolve();await work;await f.invoke('GatewayRuntimeRecover');const count=f.calls.length;
  assert.deepEqual(await f.invoke('GatewayRuntimeRecover'),{ok:true,result:{closed:true}});assert.equal(f.calls.length,count);assert.equal(f.client.state,'CLOSED');
});
test('actual lifetime protocol and pairing adapter share source nonce epoch and original deadline with fake IO only',async()=>{
  for(const slow of [false,true]){
    let clock=0,connections=0,calls=0;const key=Buffer.alloc(32,7);
    class FakeSocket extends EventEmitter{
      connecting=false;
      write(bytes,callback){
        queueMicrotask(()=>{
          callback();if(bytes.toString().startsWith('HWGCLAUTH1')){
            const signature=crypto.createHmac('sha256',key).update(`HyperWatch-Gateway-CoreLifetime-auth-v1|1.3.7|9|${source.sourceCommit}|${source.sourceTree}|${identity.coreNonce}|${identity.helperEpoch}`).digest('base64');
            this.emit('data',Buffer.from(`HWGCLAUTH1|${identity.helperEpoch}|${signature}\nHWGCL1|1.3.7|9|${source.sourceCommit}|${source.sourceTree}|${identity.coreNonce}|${identity.helperEpoch}|${'f'.repeat(64)}|0|CHALLENGE\n`));
          }
        });return true;
      }
      destroy(){queueMicrotask(()=>this.emit('close'));}
    }
    const client=createGatewayOwnerChannelClient(source,{now:()=>clock,
      lifetime:(build,options)=>{
        clock=1000;return createGatewayCoreLifetimeChannel(build,{...options,nonce:()=>identity.coreNonce,
          loadKey:()=>{if(slow)clock=5500;return Buffer.from(key);},connect:()=>{connections++;return new FakeSocket();}});
      },
      call:async(service,operation)=>{calls++;return {ok:true,result:{owner:identity,result:{[operation==='GatewayRuntimeRecover'?'closed':'retained']:true}}};},
    });
    const opening=client.call('helper','GatewayRuntimeOpen',source,{timeoutMs:5000});
    if(slow){await assert.rejects(opening);assert.equal(connections,0);assert.equal(calls,0);}
    else{await opening;client.assertLive();assert.equal(connections,1);assert.equal(calls,1);}
    await client.call('helper','GatewayRuntimeRecover',{}, {timeoutMs:5000});assert.equal(client.state,'CLOSED');
  }
});
