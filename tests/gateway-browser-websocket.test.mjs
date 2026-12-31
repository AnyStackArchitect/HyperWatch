// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import {createGatewayBrowserWebSocket} from '../src/gateway-browser-websocket.mjs';
import {expiryTimer} from '../src/gateway-browser-proof.mjs';
import {withoutPresses} from '../src/gateway-instructions.mjs';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
const masked=(opcode,data)=>{const body=Buffer.from(data),mask=Buffer.from([1,2,3,4]);assert.ok(body.length<126);return Buffer.concat([Buffer.from([0x80|opcode,0x80|body.length]),mask,Buffer.from(body.map((byte,index)=>byte^mask[index%4]))]);};
function fixture(change={}){
  let clock=0;const effects=[],options={},messages=[];
  class Socket extends Duplex{
    constructor(){super();this.bytes=Buffer.alloc(0);}
    _read(){}
    _write(data,encoding,done){this.bytes=Buffer.concat([this.bytes,data]);if(options.write)options.write(data);done();}
    setTimeout(){return this;}setNoDelay(){return this;}
  }
  const socket=new Socket(),request={method:'GET',url:'/api/managed-rdp/sessions/33333333-3333-4333-8333-333333333333/websocket',
    rawHeaders:['Upgrade','websocket','Connection','Upgrade','Sec-WebSocket-Key',Buffer.alloc(16,1).toString('base64'),'Sec-WebSocket-Version','13','Sec-WebSocket-Protocol','guacamole'],...change};
  const owner=createGatewayBrowserWebSocket({request,socket,head:Buffer.alloc(0),now:()=>clock,
    async authorize(remaining){effects.push(['authorize',remaining]);if(options.authorize)await options.authorize();},
    assertForward(){if(options.revoked)throw new Error('REVOKED');},assertFresh(){if(options.stale)throw new Error('PAUSED');},pausedMilliseconds:()=>options.paused??0,
    async onMessage(text,left){left();messages.push(text);},onFailure(){effects.push(['failure']);}});
  return {owner,socket,options,messages,effects,advance(value){clock=value;}};
}

test('keys and clicks held back by a pause are dropped, and releases and everything else still pass',async()=>{
  for(const paused of [false,true]){
    const f=fixture();await f.owner.accept();const wait=deferred();f.options.authorize=()=>wait.promise;
    for(const text of ['3.key,2.65,1.1;','3.key,2.65,1.0;','5.mouse,1.1,1.2,1.1;','4.sync,1.7;'])f.socket.push(masked(1,text));
    for(let i=0;i<12;i++)await tick();assert.deepEqual(f.messages,[]);if(paused)f.options.paused=12000;
    wait.resolve();for(let i=0;i<12;i++)await tick();
    assert.equal(f.messages.join(''),(paused?'':'3.key,2.65,1.1;')+'3.key,2.65,1.0;'+(paused?'':'5.mouse,1.1,1.2,1.1;')+'4.sync,1.7;');
    // What is pressed afterwards is new and passes.
    f.socket.push(masked(1,'3.key,2.66,1.1;'));for(let i=0;i<12;i++)await tick();assert.equal(f.messages.at(-1),'3.key,2.66,1.1;');
    assert.equal(f.owner.state,'OPEN');await f.owner.close();
  }
});
test('only complete instructions are taken apart, whatever their elements contain',()=>{
  const text='4.argv,17.3.key,2.65,1.1;😀a,1.x;3.key,2.65,1.1;5.touch,1.1;3.nop;';
  assert.equal(withoutPresses(text),'4.argv,17.3.key,2.65,1.1;😀a,1.x;3.nop;');assert.equal(withoutPresses(''),'');
  for(const broken of ['3.key,2.65,1.1','3.nop;4.syn;','x','3.nop;3','03.nop;','9.nop;'])assert.throws(()=>withoutPresses(broken));
});
test('the picture that waits for a paused session is sent once it goes on, and never without a fresh confirmation',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred(),before=f.socket.bytes.length;f.options.authorize=()=>wait.promise;
  const sent=f.owner.send('3.img;',()=>{});await tick();assert.equal(f.socket.bytes.length,before);
  wait.resolve();await sent;assert.ok(f.socket.bytes.length>before);await f.owner.close();
  const g=fixture();await g.owner.accept();const size=g.socket.bytes.length;g.options.stale=true;
  await assert.rejects(g.owner.send('3.img;',()=>{}));assert.equal(g.socket.bytes.length,size);assert.equal(g.owner.state,'HOLD');await g.owner.close();
});
test('a limit is not reached while the clock of a paused session stands still',async()=>{
  let clock=0,expired=0;const left=()=>{if(clock>=30)throw new Error('late');return 30-clock;},pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  expiryTimer(left,()=>expired++);const cancel=expiryTimer(left,()=>{expired+=10;});await pause(120);assert.equal(expired,0);
  cancel();clock=30;await pause(120);assert.equal(expired,1);
});
test('browser leg is inert until accept and buffers only source-fenced initial pixels before upgrade',async()=>{
  const f=fixture();assert.equal(f.socket.bytes.length,0);assert.equal(f.owner.accepted,false);
  await f.owner.send('3.nop;',()=>{});assert.equal(f.socket.bytes.length,0);await f.owner.accept();
  assert.equal(f.owner.accepted,true);assert.equal(f.owner.state,'OPEN');assert.match(f.socket.bytes.toString(),/^HTTP\/1.1 101 Switching Protocols/);
  f.socket.push(masked(1,'3.nop;'));await tick();await tick();assert.deepEqual(f.messages,['3.nop;']);await f.owner.close();assert.equal(f.owner.state,'CLOSED');
});

test('raw duplicate or unsupported handshake headers reject before any HTTP101',()=>{
  const valid=['Upgrade','websocket','Connection','Upgrade','Sec-WebSocket-Key',Buffer.alloc(16).toString('base64'),'Sec-WebSocket-Version','13','Sec-WebSocket-Protocol','guacamole'];
  for(const rawHeaders of [valid.concat(['Connection','Upgrade']),valid.concat(['Sec-WebSocket-Extensions','permessage-deflate','Sec-WebSocket-Extensions','foreign']),valid.concat(['Content-Length','1']),valid.slice(0,-2),valid.map(item=>item==='13'?'8':item)])assert.throws(()=>fixture({rawHeaders}));
});

test('HTTP101 is recorded at its first attempted write and a lost write never authorizes fallback',async()=>{
  const f=fixture();f.options.write=()=>{throw new Error('LOST_HTTP101');};await assert.rejects(f.owner.accept());
  assert.equal(f.owner.accepted,true);assert.equal(f.owner.state,'HOLD');await assert.rejects(f.owner.accept());await f.owner.close();
});

test('native revocation before upgrade sends no handshake or buffered pixels',async()=>{
  const f=fixture();f.options.authorize=async()=>{f.options.revoked=true;};await assert.rejects(f.owner.accept());
  assert.equal(f.socket.bytes.length,0);assert.equal(f.owner.accepted,false);await f.owner.close();
});

test('the handshake permit ends before automatic vendor close and protocol-error responses',async()=>{
  for(const frame of [masked(8,''),Buffer.from([0x81,0])]){
    const f=fixture();await f.owner.accept();const bytes=f.socket.bytes.length;f.socket.push(frame);await tick();
    assert.equal(f.socket.bytes.length,bytes);assert.equal(f.owner.state,'HOLD');await f.owner.close();
  }
});

test('browser ping requires current native authorization and automatic pong is disabled',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred();f.options.authorize=()=>wait.promise;
  const bytes=f.socket.bytes.length;f.socket.push(masked(9,'ping'));await tick();assert.equal(f.socket.bytes.length,bytes);
  wait.resolve();await tick();assert.equal(f.socket.bytes[bytes]&15,10);await f.owner.close();
});

test('coalesced display acknowledgments preserve order through bounded pending text batching',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred();f.options.authorize=()=>wait.promise;
  f.socket.push(Buffer.concat(Array.from({length:8},(_,i)=>masked(1,`4.sync,1.${i};`))));
  for(let i=0;i<12;i++)await tick();
  assert.equal(f.owner.state,'OPEN');assert.deepEqual(f.messages,[]);
  wait.resolve();for(let i=0;i<12;i++)await tick();
  assert.equal(f.messages.join(''),Array.from({length:8},(_,i)=>`4.sync,1.${i};`).join(''));await f.owner.close();
});

test('ordinary queued display acknowledgments do not expire behind repeated native authorization',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred();let clock=0;
  f.options.authorize=async()=>{await wait.promise;clock+=1700;f.advance(clock);};
  const messages=Array.from({length:4},(_,i)=>`4.sync,1.${i};`);
  f.socket.push(Buffer.concat(messages.map(value=>masked(1,value))));
  for(let i=0;i<10;i++)await tick();
  wait.resolve();for(let i=0;i<10;i++)await tick();
  assert.equal(f.owner.state,'OPEN');assert.equal(f.messages.join(''),messages.join(''));
  await f.owner.close();
});

test('text batching retains a finite frame limit while native authorization is blocked',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred();f.options.authorize=()=>wait.promise;
  f.socket.push(Buffer.concat(Array.from({length:49},()=>masked(1,'3.nop;'))));
  for(let i=0;i<60;i++)await tick();assert.equal(f.owner.state,'HOLD');assert.deepEqual(f.messages,[]);
  wait.resolve();await tick();await f.owner.close();
});

test('pending text never joins across an independently authorized ping',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred();f.options.authorize=()=>wait.promise;let atPong=null;
  f.options.write=data=>{if((data[0]&15)===10)atPong=f.messages.join('');};
  f.socket.push(Buffer.concat([masked(1,'FIRST'),masked(1,'SECOND'),masked(9,'ping'),masked(1,'THIRD'),masked(1,'FOURTH')]));
  for(let i=0;i<10;i++)await tick();wait.resolve();for(let i=0;i<15;i++)await tick();
  assert.equal(f.owner.state,'OPEN');assert.equal(atPong,'FIRSTSECOND');assert.equal(f.messages.join(''),'FIRSTSECONDTHIRDFOURTH');await f.owner.close();
});

test('a text batch keeps the first queued deadline instead of starting a new budget when drained',async()=>{
  const f=fixture();await f.owner.accept();const wait=deferred();let checks=0;
  f.options.authorize=async()=>{if(++checks===1){await wait.promise;f.advance(4500);}else f.advance(5100);};
  f.socket.push(Buffer.concat([masked(1,'FIRST'),masked(1,'SECOND'),masked(1,'THIRD')]));
  for(let i=0;i<8;i++)await tick();wait.resolve();for(let i=0;i<10;i++)await tick();
  assert.equal(f.owner.state,'HOLD');assert.deepEqual(f.messages,['FIRST']);await f.owner.close();
});

test('expired buffered output cannot cross the upgrade after the parent fence expires',async()=>{
  const f=fixture();await f.owner.send('PRIVATE_PIXELS',()=>{if(f.options.expired)throw new Error('EXPIRED');});f.options.expired=true;
  await assert.rejects(f.owner.accept());assert.equal(f.owner.accepted,true);assert.equal(f.socket.bytes.includes(Buffer.from('PRIVATE_PIXELS')),false);await f.owner.close();
});

test('binary browser input and stale current authorization cannot reach the upstream callback',async()=>{
  for(const mode of ['binary','authorization']){
    const f=fixture();await f.owner.accept();if(mode==='authorization')f.options.authorize=async()=>{throw new Error('STALE');};
    f.socket.push(masked(mode==='binary'?2:1,'3.nop;'));await tick();await tick();assert.deepEqual(f.messages,[]);assert.equal(f.owner.state,'HOLD');await f.owner.close();
  }
});

test('the initial HTTP101 ends its permit before an immediate close can respond',async()=>{
  const f=fixture();let armed=false;f.options.write=()=>{if(!armed){armed=true;f.options.revoked=true;f.socket.push(masked(8,''));}};
  await assert.rejects(f.owner.accept());assert.equal(f.owner.accepted,true);
  const bytes=f.socket.bytes,headEnd=bytes.indexOf(Buffer.from('\r\n\r\n'))+4;
  assert.equal(bytes.length,headEnd);await f.owner.close();
});

test('large valid UTF8 downstream output is split only at character boundaries',async()=>{
  const f=fixture();await f.owner.accept();const before=f.socket.bytes.length,emoji=String.fromCodePoint(0x1f600),text='x'.repeat(65535)+emoji;
  await f.owner.send(text,()=>{});const frames=f.socket.bytes.subarray(before);assert.equal(frames[0],0x81);assert.equal(frames[1],126);
  const firstLength=frames.readUInt16BE(2);assert.equal(firstLength,65535);assert.equal(new TextDecoder('utf8',{fatal:true}).decode(frames.subarray(4,4+firstLength)),'x'.repeat(65535));
  const second=frames.subarray(4+firstLength);assert.equal(second[0],0x81);assert.equal(new TextDecoder('utf8',{fatal:true}).decode(second.subarray(2)),emoji);await f.owner.close();
});


test('a normal browser compression offer is ignored without negotiating extensions or accepting compressed frames',async()=>{
  const rawHeaders=['Upgrade','websocket','Connection','Upgrade','Sec-WebSocket-Key',Buffer.alloc(16).toString('base64'),'Sec-WebSocket-Version','13','Sec-WebSocket-Protocol','guacamole',
    'Sec-WebSocket-Extensions','permessage-deflate; client_max_window_bits'];
  const f=fixture({rawHeaders});await f.owner.accept();assert.equal(f.socket.bytes.toString().toLowerCase().includes('sec-websocket-extensions'),false);
  const before=f.socket.bytes.length,compressed=masked(1,'3.nop;');compressed[0]|=0x40;f.socket.push(compressed);await tick();await tick();
  assert.deepEqual(f.messages,[]);assert.equal(f.socket.bytes.length,before);assert.equal(f.owner.state,'HOLD');await f.owner.close();
});


test('final native proof and the initial buffered UUID precede every concurrent downstream message',async()=>{
  const f=fixture(),wait=deferred();let checks=0;f.options.authorize=async()=>{if(++checks===2)await wait.promise;};
  await f.owner.send('INITIAL_UUID',()=>{});const opening=f.owner.accept();await tick();assert.equal(f.owner.state,'UPGRADED');
  const before=f.socket.bytes.length;await f.owner.send('LATER_DATA',()=>{});f.socket.push(Buffer.concat([masked(1,'3.nop;'),masked(9,'ping')]));
  await tick();await tick();assert.equal(f.socket.bytes.length,before);assert.deepEqual(f.messages,[]);
  wait.resolve();await opening;await tick();await tick();
  const bytes=f.socket.bytes;assert.ok(bytes.indexOf(Buffer.from('INITIAL_UUID'))>=before);assert.ok(bytes.indexOf(Buffer.from('LATER_DATA'))>bytes.indexOf(Buffer.from('INITIAL_UUID')));
  assert.deepEqual(f.messages,['3.nop;']);assert.equal(f.owner.state,'OPEN');await f.owner.close();
});

test('failure of final native proof never flushes initial or concurrent downstream data',async()=>{
  const f=fixture(),wait=deferred();let checks=0;f.options.authorize=async()=>{if(++checks===2){await wait.promise;throw new Error('FINAL_PROOF_LOST');}};
  await f.owner.send('INITIAL_UUID',()=>{});const opening=f.owner.accept(),rejected=assert.rejects(opening);await tick();await f.owner.send('LATER_DATA',()=>{});
  const before=f.socket.bytes.length;wait.resolve();await rejected;assert.equal(f.socket.bytes.length,before);assert.equal(f.owner.state,'HOLD');await f.owner.close();
});

test('retained early browser input preserves its age and cannot cross an expired acceptance fence',async()=>{
  const f=fixture(),wait=deferred();let checks=0;f.options.authorize=async()=>{if(++checks===2)await wait.promise;};
  const opening=f.owner.accept(),rejected=assert.rejects(opening);await tick();f.socket.push(masked(1,'3.nop;'));await tick();await tick();
  f.advance(5000);wait.resolve();await rejected;assert.deepEqual(f.messages,[]);await f.owner.close();
});


test('a full pre-accept output FIFO backpressures its fifth producer until native proof drains a slot',async()=>{
  const f=fixture(),wait=deferred();let checks=0;f.options.authorize=async()=>{if(++checks===2)await wait.promise;};
  for(let i=0;i<4;i++)await f.owner.send(String(i).repeat(65536),()=>{});
  let done=false;const fifth=f.owner.send('FIFTH',()=>{}).then(()=>{done=true;});const opening=f.owner.accept();await tick();
  assert.equal(done,false);assert.equal(f.socket.bytes.includes(Buffer.from('FIFTH')),false);wait.resolve();await opening;await fifth;
  assert.equal(done,true);assert.ok(f.socket.bytes.indexOf(Buffer.from('FIFTH'))>f.socket.bytes.indexOf(Buffer.from('3'.repeat(65536))));
  assert.equal(f.owner.state,'OPEN');await f.owner.close();
});


test('acceptance fences its original deadline after the final actual socket resume',async()=>{
  const f=fixture();let proofs=0,armed=false;f.options.authorize=async()=>{if(++proofs===2)armed=true;};
  const original=f.socket.resume;f.socket.resume=function(...args){const result=Reflect.apply(original,this,args);if(armed && f.owner.state==='OPEN')f.advance(5000);return result;};
  await assert.rejects(f.owner.accept());assert.equal(f.owner.state,'HOLD');await f.owner.close();
});
