// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {canonicalManagedPublicationPath,expectedManagedPublicationPath} from './fixtures/managed-publication.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createManagedRdpTunnel} from '../public/managed-rdp-tunnel.js';
const id='33333333-3333-4333-8333-333333333333',channel='55555555-5555-4555-8555-555555555555';
const initial='0.,36.'+id+';',tick=()=>new Promise(resolve=>setImmediate(resolve));
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
function guacamole(){
  const context=vm.createContext({window:{},navigator:{}});vm.runInContext(fs.readFileSync(new URL('../public/vendor/guacamole/guacamole-common-1.6.0.min.js',import.meta.url),'utf8'),context,{timeout:1000});return context.Guacamole;
}
const response=value=>({ok:true,status:200,body:{getReader(){let sent=false;return {async read(){if(sent)return {done:true};sent=true;return {done:false,value:new TextEncoder().encode(JSON.stringify(value))};},releaseLock(){},async cancel(){}};}}});
function fixture(){
  const sockets=[],calls=[],timers=new Map(),messages=[],errors=[],reads=[],waiting=[],effects=new Map(),options={},delays=new Map();let timerId=0,clock=0;
  class Socket{
    constructor(url,protocol){const target=new URL(url);this.publicationUrl=url;this.url=target.origin+canonicalManagedPublicationPath(target.pathname);this.protocol=protocol;this.bufferedAmount=0;this.closed=false;this.sent=[];sockets.push(this);}
    close(){if(this.closed)return;this.closed=true;queueMicrotask(()=>this.onclose?.({reason:'PRIVATE_NOT_FOR_UI'}));}
    send(value){this.sent.push(value);}
    open(){this.onopen?.();}message(value){this.onmessage?.({data:value});}
  }
  const fetchRequest=async(url,settings)=>{
    url=canonicalManagedPublicationPath(url);
    calls.push({url,settings,body:JSON.parse(settings.body)});
    assert.equal(settings.credentials,'same-origin');assert.equal(settings.redirect,'error');assert.equal(settings.cache,'no-store');
    if(url.endsWith('/end'))return options.end?options.end():response({closed:true});
    assert.equal(JSON.parse(settings.body).channel,channel);
    if(url.endsWith('/connect')){if(options.connect)await options.connect(settings);return response({connected:true});}
    if(url.endsWith('/write')){
      const value=JSON.parse(settings.body),old=effects.get(value.sequence);if(old!==undefined)assert.equal(value.data,old);else effects.set(value.sequence,value.data);
      if(options.write)await options.write(value,settings);const refused=options.reply?.();if(refused)return refused;return response({accepted:value.sequence});
    }
    if(url.endsWith('/read')){
      if(reads.length)return response(reads.shift());
      return new Promise((resolve,reject)=>{
        const item={resolve:value=>resolve(response(value)),reject};waiting.push(item);
        settings.signal.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')),{once:true});
      });
    }
    throw new Error('UNKNOWN_ROUTE');
  };
  const tunnel=createManagedRdpTunnel({sessionId:id,Guacamole:guacamole(),fetchRequest,WebSocketType:Socket,origin:'https://hyperwatch.test',randomUUID:()=>channel,
    schedule:(callback,milliseconds)=>{assert.ok(milliseconds>0 && milliseconds<=10000);const key=++timerId;timers.set(key,callback);delays.set(key,milliseconds);return key;},cancel:key=>{timers.delete(key);options.onCancel?.();},now:()=>clock});
  tunnel.oninstruction=(opcode,args)=>messages.push([opcode,Array.from(args)]);tunnel.onerror=status=>errors.push(status.message);
  const emitRead=value=>{const item=waiting.shift();if(item)item.resolve(value);else reads.push(value);};
  return {tunnel,sockets,calls,timers,messages,errors,effects,options,emitRead,advance:value=>{clock=value;},
    // Fires the timer that was set last with this delay.
    fire(milliseconds){const key=[...timers.keys()].filter(value=>delays.get(value)===milliseconds).at(-1);assert.ok(key,'no such timer');const callback=timers.get(key);timers.delete(key);callback();},async http(){emitRead({sequence:1,messages:[initial]});tunnel.connect();sockets[0].onerror();await tick();assert.equal(tunnel.uuid,id);},async close(){await tunnel.disconnect();await tick();}};
}

test('disconnect verifies a single close acknowledgement and retains uncertainty on rejection or timeout',async()=>{
  const confirmed=fixture();assert.equal(await confirmed.tunnel.disconnect(),true);
  for(const end of [()=>({status:503}),()=>response({closed:false}),()=>response({closed:true,extra:true}),()=>{throw new Error('network loss');}]){
    const f=fixture();f.options.end=end;
    const closing=f.tunnel.disconnect();assert.equal(f.tunnel.disconnect(),closing);
    assert.equal(await closing,false);
    assert.equal(f.calls.filter(value=>value.url.endsWith('/end')).length,1);
  }
  const f=fixture(), late=deferred();f.options.end=()=>late.promise;
  const closing=f.tunnel.disconnect();await tick();
  f.timers.values().next().value();
  assert.equal(await closing,false);
  late.resolve(response({closed:true}));await tick();
  assert.equal(await f.tunnel.disconnect(),false);
  assert.equal(f.calls.filter(value=>value.url.endsWith('/end')).length,1);
  for(const [elapsed,expected] of [[2100,true],[5000,false]]){
    const timed=fixture(), reply=deferred();timed.options.end=()=>reply.promise;
    const result=timed.tunnel.disconnect();await tick();timed.advance(elapsed);
    reply.resolve(response({closed:true}));assert.equal(await result,expected);
    assert.equal(timed.calls.filter(value=>value.url.endsWith('/end')).length,1);
  }
});

test('browser tunnel is inert and the actual pinned parser accepts only its own Core UUID',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);assert.equal(f.sockets.length,0);f.tunnel.connect();const socket=f.sockets[0];
  assert.equal(socket.url,`wss://hyperwatch.test/api/managed-rdp/sessions/${id}/websocket`);assert.equal(socket.protocol,'guacamole');socket.open();socket.message(initial+'3.nop;');
  assert.equal(f.tunnel.uuid,id);assert.deepEqual(f.messages,[['nop',[]]]);f.tunnel.sendMessage('text',String.fromCodePoint(0x1f600));assert.equal(socket.sent[0],'4.text,1.'+String.fromCodePoint(0x1f600)+';');await f.close();
});

test('WebSocket failure before acceptance may attempt the same-origin HTTP fallback once',async()=>{
  const f=fixture();await f.http();assert.equal(f.calls.filter(value=>value.url.endsWith('/connect')).length,1);
  assert.equal(f.calls.find(value=>value.url.endsWith('/connect')).body.channel,channel);assert.equal(f.errors.length,0);await f.close();
});

test('an accepted WebSocket failure never attempts HTTP adoption and owns termination once',async()=>{
  const f=fixture();f.tunnel.connect();f.sockets[0].open();f.sockets[0].onclose({reason:'PRIVATE_RECEIPT'});await tick();
  assert.equal(f.calls.filter(value=>value.url.endsWith('/connect')).length,0);assert.equal(f.calls.filter(value=>value.url.endsWith('/end')).length,1);
  assert.deepEqual(f.errors,['transport ws-closed']);await f.close();assert.equal(f.calls.filter(value=>value.url.endsWith('/end')).length,1);
});

test('an unobserved HTTP input reply retries the exact page channel sequence and payload without a second input effect',async()=>{
  const f=fixture();await f.http();let failed=false;f.options.write=async()=>{if(!failed){failed=true;throw new TypeError('SYNTHETIC_LOST_REPLY');}};
  f.tunnel.sendMessage('nop');await tick();await tick();const writes=()=>f.calls.filter(value=>value.url.endsWith('/write'));
  assert.equal(writes().length,1,'it asked again without a break');f.fire(1000);await tick();await tick();check(writes());
  function check(writes){assert.equal(writes.length,2);assert.equal(writes[0].settings.body,writes[1].settings.body);assert.equal(f.effects.size,1);assert.equal(f.errors.length,0);}
  await f.close();
});

test('duplicate HTTP batch IDs are never fed to the parser twice',async()=>{
  const f=fixture();await f.http();f.emitRead({sequence:1,messages:[initial+'3.nop;']});await tick();f.emitRead({sequence:2,messages:['3.nop;']});await tick();
  assert.deepEqual(f.messages,[['nop',[]]]);await f.close();
});

test('a different initial UUID malformed data or a finite input overflow closes without revealing payload details',async()=>{
  const f=fixture();f.tunnel.connect();f.sockets[0].open();f.sockets[0].message('0.,36.44444444-4444-4444-8444-444444444444;');await tick();
  assert.equal(f.tunnel.uuid,null);assert.deepEqual(f.errors,['transport instruction']);await f.close();
  const g=fixture();g.tunnel.connect();g.sockets[0].open();g.sockets[0].message(initial);g.tunnel.sendMessage('text','x'.repeat(65536));await tick();
  assert.equal(g.sockets[0].sent.length,0);assert.equal(g.errors.length,1);await g.close();
});

test('disconnect aborts pending HTTP work and cannot publish a late connection result',async()=>{
  const f=fixture(),wait=deferred();f.options.connect=()=>wait.promise;f.tunnel.connect();f.sockets[0].onerror();await tick();
  const closing=f.tunnel.disconnect();wait.resolve();await closing;await tick();assert.equal(f.calls.filter(value=>value.url.endsWith('/read')).length,0);assert.deepEqual(f.messages,[]);assert.equal(f.timers.size,0);
});

test('bounded pending HTTP inputs fail closed instead of dropping or replaying an unknown command',async()=>{
  const f=fixture(),wait=deferred();await f.http();f.options.write=()=>wait.promise;
  for(let i=0;i<18;i++)f.tunnel.sendMessage('text','x'.repeat(60000));await tick();wait.resolve();await tick();
  assert.deepEqual(f.errors,['transport input-backpressure']);assert.ok(f.effects.size<=1);await f.close();
});

test('input during an HTTP request travels in order with the next one, without closing the session',async()=>{
  const f=fixture(),wait=deferred();await f.http();f.options.write=()=>wait.promise;
  // Three notches of a mouse wheel, and then a copied text of 60,000 characters.
  const wheel=Array.from({length:6},(_,i)=>['mouse','10','10',i%2?'0':'16']);
  const text=[['clipboard','0','text/plain'],...Array.from({length:10},()=>['blob','0','A'.repeat(8000)]),['end','0']];
  for(const input of [...wheel,...text])f.tunnel.sendMessage(...input);
  await tick();assert.deepEqual([...f.effects.values()],['5.mouse,2.10,2.10,2.16;'],'a second request left before the first was answered');
  wait.resolve();for(let i=0;i<6;i++)await tick();
  const encode=input=>input.map(value=>`${value.length}.${value}`).join(',')+';',sent=[...f.effects.values()];
  assert.equal(sent.join(''),[...wheel,...text].map(encode).join(''));
  assert.equal(sent.length,3);assert.ok(sent.every(value=>value.length<=65536));
  assert.deepEqual(f.errors,[]);assert.equal(f.tunnel.isConnected(),true);await f.close();
});

test('the longest copied text leaves in one go, and waiting WebSocket input stays bounded',async()=>{
  // 256 KB are 44 pieces of 6,048 bytes, which grow by a third on their way.
  const paste=tunnel=>{tunnel.sendMessage('clipboard','0','text/plain');for(let i=0;i<44;i++)tunnel.sendMessage('blob','0','A'.repeat(8064));tunnel.sendMessage('end','0');};
  const f=fixture();f.tunnel.connect();const socket=f.sockets[0];socket.open();socket.message(initial);
  socket.send=value=>{socket.sent.push(value);socket.bufferedAmount+=value.length;};
  paste(f.tunnel);assert.deepEqual(f.errors,[]);assert.equal(socket.sent.length,46);assert.ok(socket.bufferedAmount>350000);
  f.tunnel.sendMessage('key','65','1');assert.equal(socket.sent.length,47);
  for(let i=0;i<3;i++)paste(f.tunnel);
  assert.deepEqual(f.errors,['transport input-backpressure']);assert.ok(socket.bufferedAmount<=1048576);await f.close();
  const g=fixture();await g.http();paste(g.tunnel);for(let i=0;i<20;i++)await tick();
  assert.deepEqual(g.errors,[]);assert.equal([...g.effects.values()].join('').split('4.blob').length,45);await g.close();
});

test('one credential-sized batch remains one bounded item in WebSocket and HTTP modes',async()=>{
  for(const http of [false,true]){
    const f=fixture();if(http)await f.http();else{f.tunnel.connect();f.sockets[0].open();f.sockets[0].message(initial);}
    f.tunnel.sendMessageBatch(()=>{for(let i=0;i<12;i++)f.tunnel.sendMessage('nop');});await tick();
    const sent=http?[...f.effects.values()]:f.sockets[0].sent;
    assert.deepEqual(sent,['3.nop;'.repeat(12)]);assert.equal(f.errors.length,0);await f.close();
  }
});

test('one display flush groups its synchronous acknowledgments into one bounded transport item',async()=>{
  for(const http of [false,true]){
    const f=fixture();if(http)await f.http();else{f.tunnel.connect();f.sockets[0].open();f.sockets[0].message(initial);}
    const expected=Array.from({length:8},(_,i)=>`4.sync,1.${i};`).join('');
    for(let i=0;i<8;i++)f.tunnel.sendMessage('sync',i);
    await tick();
    assert.deepEqual(http?[...f.effects.values()]:f.sockets[0].sent,[expected]);
    assert.equal(f.errors.length,0);await f.close();
  }
});

test('display batches preserve input order, finite count and their first deadline',async()=>{
  const f=fixture();f.tunnel.connect();f.sockets[0].open();f.sockets[0].message(initial);
  for(let i=0;i<129;i++)f.tunnel.sendMessage('sync',i);
  f.tunnel.sendMessage('nop');await tick();
  const expected=Array.from({length:129},(_,i)=>`4.sync,${String(i).length}.${i};`);
  assert.deepEqual(f.sockets[0].sent,[expected.slice(0,128).join(''),expected[128],'3.nop;']);await f.close();
  for(const fault of ['disconnect','deadline']){
    const g=fixture();g.tunnel.connect();g.sockets[0].open();g.sockets[0].message(initial);
    g.tunnel.sendMessage('sync',1);
    if(fault==='disconnect')await g.tunnel.disconnect();else g.advance(5000);
    await tick();assert.deepEqual(g.sockets[0].sent,[]);
    assert.equal(g.errors.length,fault==='deadline'?1:0);await g.close();
  }
});

test('batch overflow or callback failure sends no partial credential instructions',async()=>{
  for(const fault of ['count','bytes','callback','reentrant-close']){
    const f=fixture();f.tunnel.connect();f.sockets[0].open();f.sockets[0].message(initial);
    assert.throws(()=>f.tunnel.sendMessageBatch(()=>{
      f.tunnel.sendMessage('nop');
      if(fault==='count')for(let i=0;i<12;i++)f.tunnel.sendMessage('nop');
      else if(fault==='bytes')f.tunnel.sendMessage('text','x'.repeat(65520));
      else if(fault==='reentrant-close')f.tunnel.disconnect();
      else throw new Error('PRIVATE_CALLBACK_DETAIL');
    }));
    await tick();assert.equal(f.sockets[0].sent.length,0);assert.equal(f.errors.length,fault==='reentrant-close'?0:1);await f.close();
  }
});


test('real timeout rejection cannot publish a late HTTP connection even if a transport ignores AbortSignal',async()=>{
  const f=fixture(),wait=deferred();f.options.connect=()=>wait.promise;f.tunnel.connect();f.sockets[0].onerror();await tick();
  [...f.timers.values()][0]();await tick();assert.equal(f.calls.filter(value=>value.url.endsWith('/connect')).length,1);
  assert.equal(f.errors.length,1);wait.resolve();await tick();assert.equal(f.tunnel.uuid,null);assert.equal(f.calls.filter(value=>value.url.endsWith('/read')).length,0);await f.close();
});

test('a request result fences its original monotonic deadline after timer cleanup before opening HTTP mode',async()=>{
  const f=fixture();let armed=false;f.options.connect=async()=>{armed=true;};f.options.onCancel=()=>{if(armed)f.advance(5000);};
  f.tunnel.connect();f.sockets[0].onerror();await tick();assert.equal(f.errors.length,1);assert.equal(f.calls.filter(value=>value.url.endsWith('/read')).length,0);await f.close();
});

test('an indefinitely fragmented incomplete protocol instruction cannot grow the browser parser without a bound',async()=>{
  const f=fixture();f.tunnel.connect();f.sockets[0].open();f.sockets[0].message(initial);
  f.sockets[0].message('9999999.'+'x'.repeat(65528));for(let i=0;i<16;i++)f.sockets[0].message('x'.repeat(65536));
  await tick();assert.equal(f.errors.length,1);assert.equal(f.sockets[0].closed,true);await f.close();
});


test('synchronous CLOSED callback reentry shares the already rooted termination promise',async()=>{
  const f=fixture();f.tunnel.connect();let reentered;f.tunnel.onstatechange=state=>{if(state===2)reentered=f.tunnel.disconnect();};
  const closing=f.tunnel.disconnect();assert.equal(reentered,closing);await closing;await tick();assert.equal(f.calls.filter(value=>value.url.endsWith('/end')).length,1);
});

test('lost and late HTTP results are asked for again for thirty seconds in all, and a refusal ends at once',async()=>{
  const f=fixture();await f.http();let attempts=0,clock=0;f.options.write=async()=>{attempts++;f.advance(clock+=4900);throw new TypeError('LOST');};
  f.tunnel.sendMessage('nop');for(let count=0;count<30;count++)await tick();
  assert.equal(attempts,7);assert.equal(f.effects.size,1);assert.deepEqual(f.errors,['transport http-write']);
  assert.equal(new Set(f.calls.filter(value=>value.url.endsWith('/write')).map(value=>value.settings.body)).size,1);await f.close();
  for(const [status,again] of [[503,true],[502,true],[504,true],[403,false],[500,false]]){
    const g=fixture();await g.http();let first=true;g.options.reply=()=>{if(!first)return null;first=false;g.advance(2000);return {ok:false,status};};
    g.tunnel.sendMessage('nop');for(let count=0;count<5;count++)await tick();
    assert.equal(g.calls.filter(value=>value.url.endsWith('/write')).length,again?2:1);assert.equal(g.errors.length,again?0:1);await g.close();
  }
});

test('late WebSocket acceptance and initial UUID cannot outrun delayed startup timer delivery',async()=>{
  const f=fixture();f.tunnel.connect();f.advance(10000);f.sockets[0].open();f.sockets[0].message(initial);await tick();
  assert.equal(f.tunnel.uuid,null);assert.equal(f.errors.length,1);assert.equal(f.calls.filter(value=>value.url.endsWith('/connect')).length,0);await f.close();
});

test('initial UUID publication fences startup age after timer cleanup before client callbacks',async()=>{
  const f=fixture();f.tunnel.connect();f.sockets[0].open();f.options.onCancel=()=>f.advance(10000);f.sockets[0].message(initial);await tick();
  assert.equal(f.tunnel.uuid,null);assert.equal(f.errors.length,1);assert.deepEqual(f.messages,[]);await f.close();
});

test('the browser accepts a delayed first WebSocket UUID on the original connection',async()=>{
  const f=fixture();f.tunnel.connect();f.advance(4800);f.sockets[0].open();
  f.advance(6500);f.sockets[0].message(initial);await tick();
  assert.equal(f.tunnel.uuid,id);assert.equal(f.errors.length,0);
  assert.equal(f.calls.filter(value=>value.url.endsWith('/connect')).length,0);await f.close();
});


test('UUID callback disconnect cannot resurrect OPEN after CLOSED',async()=>{
  const f=fixture(),states=[];f.tunnel.onstatechange=state=>states.push(state);
  f.tunnel.onuuid=()=>f.tunnel.disconnect();f.tunnel.connect();f.sockets[0].open();f.sockets[0].message(initial);await tick();
  assert.deepEqual(states,[0,2]);assert.equal(f.sockets[0].closed,true);
  assert.equal(f.calls.filter(value=>value.url.endsWith('/end')).length,1);await f.close();
});

for(const invalid of [-1,NaN,30000])test(`observed invalid clock ${invalid} permanently denies retry even after cleanup repairs the clock`,async()=>{
  const f=fixture();await f.http();let attempts=0,armed=false;
  f.options.write=async()=>{attempts++;armed=true;f.advance(invalid);};
  f.options.onCancel=()=>{if(armed)f.advance(0);};
  f.tunnel.sendMessage('nop');await tick();await tick();assert.equal(attempts,1);
  assert.equal(f.errors.length,1);assert.equal(f.effects.size,1);await f.close();
});

test('a closed WebSocket reports only a fixed close-code label (HW-22)',async()=>{
  const f=fixture();f.tunnel.connect();f.sockets[0].open();f.sockets[0].onclose({code:1006,reason:'PRIVATE_RECEIPT'});await tick();
  assert.deepEqual(f.errors,['transport ws-closed-1006']);assert.ok(!f.errors.join('').includes('PRIVATE'));await f.close();
});

test('per-blob acknowledgements and frame syncs leave as one ordered message, not one frame each (HW-22)',async()=>{
  const f=fixture();f.tunnel.connect();const socket=f.sockets[0];socket.open();socket.message(initial);
  for(let i=0;i<100;i++){f.tunnel.sendMessage('ack',String(i),'OK','0');if(i%10===9)f.tunnel.sendMessage('sync',String(i));}
  await tick();assert.equal(socket.sent.length,1);
  let expected='';for(let i=0;i<100;i++){expected+=`3.ack,${String(i).length}.${i},2.OK,1.0;`;if(i%10===9)expected+=`4.sync,${String(i).length}.${i};`;}
  assert.equal(socket.sent[0],expected);
  f.tunnel.sendMessage('ack','1','OK','0');f.tunnel.sendMessage('key','65','1');assert.equal(socket.sent.length,3);assert.equal(socket.sent[2],'3.key,2.65,1.1;');await f.close();
});
