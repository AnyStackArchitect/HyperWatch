// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import crypto from 'node:crypto';
import {createGatewayCoreLifetimeChannel} from '../src/gateway-core-lifetime-channel.mjs';

const build={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)},core='d'.repeat(64),epoch='e'.repeat(64),fixtureKey=Buffer.alloc(32,7);
const flush=()=>new Promise(resolve=>setImmediate(resolve));
const code={code:'GW_CORE_LIFETIME_CHANNEL_REJECTED'};
class Socket extends EventEmitter{
  connecting=false;writes=[];pending=[];destroyCalls=0;autoClose=true;autoWrites=true;handler=null;
  write(bytes,callback){
    const held={bytes:Buffer.from(bytes),callback};this.writes.push(held);this.pending.push(held);
    if(this.autoWrites)queueMicrotask(()=>this.complete(held));
    this.handler?.(held);return true;
  }
  complete(held=this.pending[0],error){if(!held)return;const i=this.pending.indexOf(held);if(i<0)return;this.pending.splice(i,1);held.callback(error);}
  destroy(){this.destroyCalls++;if(this.autoClose)queueMicrotask(()=>this.emit('close'));}
}
function fixture(options={}){
  let at=0,next=0,losses=0,connections=0,loads=0;const timers=new Map(),sockets=[],keys=[];
  let owner;
  const f={timers,sockets,keys,get losses(){return losses;},get connections(){return connections;},get loads(){return loads;},
    set(value){at=value;},tick(value){at=value;const due=[...timers].filter(([,t])=>t.at<=at);for(const [id,t] of due){if(timers.delete(id))t.callback();}},
  };
  owner=createGatewayCoreLifetimeChannel(build,{
    now:()=>at,nonce:()=>core,loadKey:()=>{loads++;const key=Buffer.from(fixtureKey);keys.push(key);return key;},
    schedule:(callback,delay)=>{const id=++next;timers.set(id,{callback,at:at+delay});return id;},cancel:id=>timers.delete(id),
    connect:()=>{connections++;const s=new Socket();sockets.push(s);return s;},onLoss:()=>{losses++;assert.ok(['DEAD','CLOSING','HOLD'].includes(owner.state));},...options,
  });
  f.owner=owner;return f;
}
function proof({purpose='HyperWatch-Gateway-CoreLifetime-auth-v1',commit=build.sourceCommit,nonce=core,helper=epoch,key=fixtureKey}={}){
  const signature=crypto.createHmac('sha256',key).update(`${purpose}|1.3.7|9|${commit}|${build.sourceTree}|${nonce}|${helper}`).digest('base64');
  return Buffer.from(`HWGCLAUTH1|${helper}|${signature}\n`);
}
const challenge=(sequence=0,nonce='f'.repeat(64))=>Buffer.from(`HWGCL1|1.3.7|9|${build.sourceCommit}|${build.sourceTree}|${core}|${epoch}|${nonce}|${sequence}|CHALLENGE\n`);
async function open(f){
  const result=f.owner.start();await flush();const s=f.sockets[0];s.emit('data',Buffer.concat([proof(),challenge()]));await result;return s;
}
async function closed(f){await f.owner.close();assert.equal(f.owner.state,'CLOSED');assert.equal(f.timers.size,0);}

test('channel construction is inert and source-bound helper authentication precedes actual ACK completion',async()=>{
  const f=fixture();assert.equal(f.connections,0);assert.equal(f.loads,0);assert.equal(f.timers.size,0);assert.equal(JSON.stringify(f.owner),'{}');
  const s=await open(f);f.owner.assertLive();assert.equal(f.owner.state,'RUNNING');assert.equal(f.owner.helperEpoch,epoch);
  assert.ok(f.keys.every(bytes=>bytes.every(value=>value===0)));
  assert.match(s.writes[0].bytes.toString(),/^HWGCLAUTH1\|1\.3\.7\|9\|/);assert.match(s.writes[1].bytes.toString(),/\|0\|ACK\n$/);
  f.set(2000);s.emit('data',challenge(1,'1'.repeat(64)));await flush();f.owner.assertLive();
  assert.equal(s.writes.length,3);await closed(f);assert.equal(f.losses,1);
});
test('actual channel retains parent absolute startup deadline across slow key loading before connect',async()=>{
  let at=1000,connections=0,loads=0;
  const f=fixture({now:()=>at,originalStartupDeadline:()=>5000,loadKey:()=>{loads++;at=5500;return Buffer.from(fixtureKey);},connect:()=>{connections++;return new Socket();}});
  await assert.rejects(f.owner.start(),code);assert.equal(loads,1);assert.equal(connections,0);await closed(f);
});
test('a long parent startup deadline cannot extend the actual channel five-second cap',async()=>{
  let at=1000,connections=0;
  const f=fixture({now:()=>at,originalStartupDeadline:()=>660000,loadKey:()=>{at=6000;return Buffer.from(fixtureKey);},connect:()=>{connections++;return new Socket();}});
  await assert.rejects(f.owner.start(),code);assert.equal(connections,0);await closed(f);
});

test('wrong HMAC key, purpose, build, Core nonce, epoch and noncanonical frames reject with fixed errors',async()=>{
  const invalid=[proof({key:Buffer.alloc(32,8)}),proof({purpose:'HyperWatch-ServiceIpc-auth-v1'}),proof({commit:'c'.repeat(40)}),proof({nonce:'c'.repeat(64)}),
    Buffer.concat([proof({helper:'c'.repeat(64)}),challenge()]),
    Buffer.from('HWGCLAUTH1|short|invalid\n'),Buffer.from(proof().toString().replace(/\n$/,'|extra\n')),Buffer.alloc(1027,65),Buffer.from('\n')];
  for(const bytes of invalid){const f=fixture(),work=f.owner.start();await flush();f.sockets[0].emit('data',bytes);await assert.rejects(work,code);assert.equal(f.losses,1);assert.equal(f.connections,1);await closed(f);}
});

test('fragmented/coalesced auth and challenge frames remain bounded and credentials never serialize',async()=>{
  const f=fixture(),work=f.owner.start();await flush();const s=f.sockets[0],bytes=Buffer.concat([proof(),challenge()]);
  for(let offset=0;offset<bytes.length;offset+=7)s.emit('data',bytes.subarray(offset,offset+7));
  await work;f.owner.assertLive();assert.equal(JSON.stringify(f.owner),'{}');await closed(f);
});

test('pre-auth transient connection retry waits for old close and retains original five-second budget',async()=>{
  const sockets=[];let count=0;
  const g=fixture({connect:()=>{count++;const socket=new Socket();socket.connecting=true;sockets.push(socket);return socket;}});
  const waiting=g.owner.start();sockets[0].autoClose=false;sockets[0].emit('error',Object.assign(new Error('SYNTHETIC'),{code:'ENOENT'}));
  assert.equal(count,1);g.tick(50);assert.equal(count,1);sockets[0].emit('close');g.tick(100);assert.equal(count,2);
  g.tick(5000);await assert.rejects(waiting,code);await closed(g);assert.equal(count,2);
});

test('post-hello errors, EOF, expiry, backward clocks and stale ACKs never reconnect or revive',async()=>{
  for(const failure of ['error','end','expiry','backward','replay']){
    const f=fixture(),s=await open(f);
    if(failure==='error')s.emit('error',Object.assign(new Error('PRIVATE_MUST_NOT_ECHO'),{code:'ENOENT'}));
    else if(failure==='end')s.emit('end');
    else if(failure==='expiry')f.tick(10000);
    else if(failure==='backward'){f.set(1);f.owner.assertLive();f.set(0);assert.throws(()=>f.owner.assertLive(),code);}
    else s.emit('data',challenge());
    assert.throws(()=>f.owner.assertLive(),code);await assert.rejects(f.owner.start(),code);assert.equal(f.connections,1);assert.equal(f.losses,1);
    if(failure==='backward'){await assert.rejects(f.owner.close(),code);assert.equal(f.owner.state,'HOLD');}
    else await closed(f);
  }
});

test('late or unknown ACK writes retain custody through socket close and explicit cleanup retry',async()=>{
  const f=fixture(),work=f.owner.start();await flush();const s=f.sockets[0];s.autoWrites=false;s.emit('data',Buffer.concat([proof(),challenge()]));
  let done=false;work.then(()=>{done=true;},()=>{});await flush();assert.equal(done,false);
  const closing=f.owner.close();await assert.rejects(work,code);await flush();f.tick(5000);await assert.rejects(closing,code);
  assert.equal(f.owner.state,'HOLD');assert.equal(s.pending.length,1);assert.equal(s.destroyCalls,1);
  s.complete();await closed(f);assert.equal(s.destroyCalls,1);assert.equal(done,false);
});

test('malformed source and key acquisition fail before connection and reentrant denial cannot leak startup',async()=>{
  for(const bad of [null,{}, {...build,extra:true},{...build,sourceCommit:'short'}])assert.throws(()=>createGatewayCoreLifetimeChannel(bad),code);
  const f=fixture({loadKey:()=>Buffer.alloc(31)});await assert.rejects(f.owner.start(),code);assert.equal(f.connections,0);await closed(f);
  let g;g=fixture({nonce:()=>{g.owner.deny();return core;}});await assert.rejects(g.owner.start(),code);assert.equal(g.loads,0);assert.equal(g.connections,0);await closed(g);
});

test('initial ACK completion retains the original startup deadline',async()=>{
  const f=fixture(),work=f.owner.start();await flush();const s=f.sockets[0];s.autoWrites=false;f.set(4999);
  s.emit('data',Buffer.concat([proof(),challenge()]));assert.equal(s.pending.length,1);f.set(5000);s.complete();
  await assert.rejects(work,code);assert.throws(()=>f.owner.assertLive(),code);await closed(f);
});

test('a later ACK that a busy server writes late keeps the channel within its lease',async()=>{
  for(const [written,alive] of [[9900,true],[10000,false]]){
    const f=fixture(),s=await open(f);s.autoWrites=false;f.set(2000);s.emit('data',challenge(1,'1'.repeat(64)));assert.equal(s.pending.length,1);
    f.set(written);s.complete();await flush();
    if(alive){f.owner.assertLive();assert.equal(f.owner.state,'RUNNING');}else assert.throws(()=>f.owner.assertLive(),code);
    await closed(f);assert.equal(f.losses,1);
  }
});

test('slow credential loading consumes the startup budget and wipes returned bytes',async()=>{
  let f;const key=Buffer.from(fixtureKey);f=fixture({loadKey:()=>{f.set(5000);return key;}});
  await assert.rejects(f.owner.start(),code);assert.ok(key.every(value=>value===0));assert.equal(f.connections,0);await closed(f);
});

test('reentrant close during connector creation waits for the actual newly retained socket',async()=>{
  let f,closing;const sockets=[];
  f=fixture({connect:()=>{closing=f.owner.close();const s=new Socket();sockets.push(s);return s;}});
  const work=f.owner.start();let completed=false;closing.then(()=>{completed=true;});assert.equal(completed,false);
  await assert.rejects(work,code);await closing;assert.equal(f.owner.state,'CLOSED');assert.equal(sockets[0].destroyCalls,1);assert.equal(f.timers.size,0);
});

test('a write that throws after submission remains held until its real callback settles',async()=>{
  const f=fixture(),work=f.owner.start(),s=f.sockets[0];s.autoWrites=false;s.handler=()=>{throw new Error('PRIVATE_SUBMITTED_WRITE');};
  await assert.rejects(work,code);const closing=f.owner.close();await flush();f.tick(5000);await assert.rejects(closing,code);
  assert.equal(f.owner.state,'HOLD');assert.equal(s.pending.length,1);s.complete();await closed(f);assert.equal(s.writes.length,1);
});

test('loss callback reentrancy shares cleanup and callback failure cannot claim CLEAN',async()=>{
  let f,closing;f=fixture({onLoss:()=>{closing=f.owner.close();}});const s=await open(f);s.emit('end');await closing;assert.equal(s.destroyCalls,1);assert.equal(f.owner.state,'CLOSED');
  const g=fixture({onLoss:()=>{throw new Error('PRIVATE_DENY_FAILURE');}}),other=await open(g);other.emit('end');await flush();
  await assert.rejects(g.owner.close(),code);assert.equal(g.owner.state,'HOLD');assert.throws(()=>g.owner.assertLive(),code);
});


test('close rejects late native proof even when the deadline timer has not fired',async()=>{
  const f=fixture(),s=await open(f);s.autoClose=false;
  const closing=f.owner.close();f.set(5000);s.emit('close');
  await assert.rejects(closing,code);assert.equal(f.owner.state,'HOLD');
  await closed(f);assert.equal(s.destroyCalls,1);
});

test('unexpected asynchronous loss work is consumed, retained and cannot certify cleanup',async()=>{
  let complete;const f=fixture({onLoss:()=>new Promise((resolve,reject)=>{complete=reject;})});
  await open(f);const closing=f.owner.close();let settled=false;closing.then(()=>{settled=true;},()=>{settled=true;});
  await flush();assert.equal(settled,false);complete(new Error('SYNTHETIC_ASYNC_LOSS'));
  await assert.rejects(closing,code);assert.equal(f.owner.state,'HOLD');assert.equal(f.timers.size,0);
  await assert.rejects(f.owner.close(),code);
});

test('reentrant close timer registration retains and cancels the returned actual handle',async()=>{
  let f,next=0;const timers=new Map();
  f=fixture({schedule:(callback,delay)=>{
    const id=++next;timers.set(id,callback);
    if(delay===5000){f.owner.deny();f.sockets[0].emit('close');assert.notEqual(f.owner.state,'CLOSED');}
    return id;
  },cancel:id=>timers.delete(id)});
  await open(f);await f.owner.close();assert.equal(f.owner.state,'CLOSED');assert.equal(timers.size,0);
});

test('cleanup cancellation consumes the original close budget and reentrancy cannot publish early',async()=>{
  let f,next=0;const timers=new Map();
  f=fixture({schedule:(callback,delay)=>{const id=++next;timers.set(id,{callback,delay});return id;},cancel:id=>{
    const held=timers.get(id);timers.delete(id);
    if(held?.delay===5000){f.set(5000);f.owner.deny();assert.notEqual(f.owner.state,'CLOSED');}
  }});
  await open(f);await assert.rejects(f.owner.close(),code);assert.equal(f.owner.state,'HOLD');assert.equal(timers.size,0);
});

test('an unknown connector allocation cannot certify CLOSED after the factory throws',async()=>{
  let orphan;const f=fixture({connect:()=>{orphan=new Socket();throw new Error('SYNTHETIC_FACTORY_AFTER_ALLOCATION');}});
  await assert.rejects(f.owner.start(),code);await assert.rejects(f.owner.close(),code);
  assert.equal(f.owner.state,'HOLD');assert.equal(orphan.destroyCalls,0);assert.equal(f.timers.size,0);
});
