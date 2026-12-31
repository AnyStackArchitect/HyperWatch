// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {Duplex} from 'node:stream';
import http from 'node:http';
import {createLocalGatewayWebSocket} from '../src/gateway-local-websocket.mjs';
import WebSocket from '../src/vendor/ws/wrapper.mjs';
import {Receiver} from '../src/vendor/ws/wrapper.mjs';
import {once} from 'node:events';
const leaf=Buffer.from('SYNTHETIC_DER_NOT_A_CERTIFICATE');
const grant={webCertificateSha256:crypto.createHash('sha256').update(leaf).digest('hex'),webAdmission:'a'.repeat(64)};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const frame=text=>{const data=Buffer.from(text);assert.ok(data.length<126);return Buffer.concat([Buffer.from([0x81,data.length]),data]);};
function fixture(){
  let clock=0,sent=false;const messages=[],events=[],options={},sockets=[];
  class Socket extends Duplex{
    constructor(){super();this.bytes=Buffer.alloc(0);this.remoteAddress='127.0.0.1';}
    _read(){}
    _write(data,encoding,done){
      this.bytes=Buffer.concat([this.bytes,data]);done();
      if(!sent && this.bytes.includes(Buffer.from('\r\n\r\n'))){
        sent=true;const key=/sec-websocket-key: ([^\r]+)/i.exec(this.bytes.toString())?.[1];
        const accept=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
        queueMicrotask(()=>this.push(Buffer.concat([Buffer.from(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${options.badAccept?'foreign':accept}\r\nSec-WebSocket-Protocol: guacamole\r\n${options.extraHeaders??''}\r\n`),...(options.early?[frame('0.,36.33333333-3333-4333-8333-333333333333;')]:[])])));
      }
      options.written?.(this.bytes);
    }
    setKeepAlive(){return this;}setTimeout(){return this;}ref(){return this;}unref(){return this;}
    getProtocol(){return 'protocol' in options?options.protocol:'TLSv1.3';}getPeerCertificate(){return {raw:'raw' in options?options.raw:options.foreign?Buffer.from('FOREIGN'):leaf};}
  }
  const dependencies={now:()=>clock,connect:value=>{events.push(['connect',value]);const socket=new Socket();sockets.push(socket);queueMicrotask(()=>socket.emit('secureConnect'));return socket;}};
  const settings={authToken:'SYNTHETIC_PRIVATE_TOKEN',connectionId:'HyperWatch - Cluster - VM',
    authorize:async remaining=>{events.push(['authorize',remaining]);if(options.authorize)await options.authorize();},
    assertForward:()=>{if(options.revoked)throw new Error('PRIVATE_POLICY');},assertFresh:()=>{if(options.paused)throw new Error('PAUSED');},
    onMessage:async(text,fence)=>{if(options.message)await options.message(fence);fence();messages.push(text);},onFailure:()=>{events.push(['failure']);return options.failure?.();}};
  const owner=createLocalGatewayWebSocket(grant,settings,dependencies);
  return {owner,settings,dependencies,events,messages,options,sockets,get clock(){return clock;},advance:value=>{clock=value;}};
}

async function clientMessages(bytes){
  const messages=[],receiver=new Receiver({isServer:true,maxPayload:65536});
  receiver.on('message',data=>messages.push(data.toString('utf8')));const finished=once(receiver,'finish');receiver.end(bytes);await finished;return messages;
}

test('large upstream input preserves complete Unicode instructions within Tomcat text-message limits',async()=>{
  const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;
  const element='€;😀'.repeat(682)+'€;',instruction=`4.text,2048.${element};`,input=instruction.repeat(3);
  await f.owner.send(input);const messages=await clientMessages(f.sockets[0].bytes.subarray(before));
  assert.deepEqual(messages,[instruction,instruction,instruction]);assert.equal(messages.join(''),input);
  assert.ok(messages.every(message=>Buffer.byteLength(message)<=8192));await f.owner.close();
});

test('oversized or incomplete large instructions reject before any upstream payload is sent',async()=>{
  for(const input of ['3.nop;4.text,8200.'+'x'.repeat(8200)+';','3.nop;4.text,9000.'+'x'.repeat(8500)]){
    const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;
    await assert.rejects(f.owner.send(input));assert.equal(f.sockets[0].bytes.length,before);await f.owner.close();
  }
});

test('expiry after the first upstream message cannot grant later messages a fresh deadline',async()=>{
  const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;
  const instruction='4.text,3000.'+'€'.repeat(2000)+'a'.repeat(1000)+';',firstFrameBytes=Buffer.byteLength(instruction)+8;
  f.options.written=bytes=>{if(bytes.length>=before+firstFrameBytes)f.advance(5000);};
  await assert.rejects(f.owner.send(instruction.repeat(2)));const messages=await clientMessages(f.sockets[0].bytes.subarray(before));
  assert.deepEqual(messages,[instruction]);assert.equal(f.owner.state,'DENIED');await f.owner.close();
});
test('upstream websocket owner is inert and sends only a fixed pinned upgrade with a private token',async()=>{
  const f=fixture();assert.equal(f.events.length,0);await f.owner.connect();assert.equal(f.owner.state,'OPEN');
  const bytes=f.sockets[0].bytes.toString();assert.match(bytes,/^GET \/guacamole\/websocket-tunnel\?token=SYNTHETIC_PRIVATE_TOKEN&GUAC_ID=HyperWatch/);
  assert.match(bytes,/sec-websocket-protocol: guacamole/i);assert.match(bytes,/X-HyperWatch-Gateway-Admission: a{64}/);
  assert.ok(!bytes.toLowerCase().includes('sec-websocket-extensions'));
  assert.ok(!JSON.stringify(f.owner).includes('TOKEN'));assert.equal(f.events.filter(value=>value[0]==='authorize').length,3);
  await f.owner.send('3.nop;');f.sockets[0].push(frame('3.nop;'));await tick();assert.deepEqual(f.messages,['3.nop;']);
  await f.owner.close();assert.equal(f.owner.state,'CLOSED');assert.equal(f.sockets[0].destroyed,true);
});
test('a foreign peer or revoked native authority cannot receive private upgrade bytes',async()=>{
  for(const mode of ['foreign','native','policy']){
    const f=fixture();if(mode==='foreign')f.options.foreign=true;
    else if(mode==='native')f.options.authorize=async()=>{throw new Error('PRIVATE_NATIVE');};else f.options.revoked=true;
    await assert.rejects(f.owner.connect());assert.ok(f.sockets.every(socket=>socket.bytes.length===0));
    await f.owner.close();assert.equal(f.owner.state,'CLOSED');
  }
});
test('nothing passes to or from the gateway while a session is paused, and it goes on afterwards',async()=>{
  const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;let release;const wait=new Promise(resolve=>{release=resolve;});
  f.options.authorize=()=>wait;f.sockets[0].push(frame('4.sync,1.1;'));const sent=f.owner.send('4.sync,1.2;');for(let i=0;i<12;i++)await tick();
  assert.deepEqual(f.messages,[]);assert.equal(f.sockets[0].bytes.length,before);assert.equal(f.owner.state,'OPEN');
  release();await sent;for(let i=0;i<12;i++)await tick();assert.deepEqual(f.messages,['4.sync,1.1;']);
  assert.deepEqual(await clientMessages(f.sockets[0].bytes.subarray(before)),['4.sync,1.2;']);
  // A confirmation that ran out in between is not enough.
  const size=f.sockets[0].bytes.length;f.options.paused=true;await assert.rejects(f.owner.send('4.sync,1.3;'));
  assert.equal(f.sockets[0].bytes.length,size);assert.equal(f.owner.state,'DENIED');await f.owner.close();
});
test('current authorization precedes every upstream and downstream data message',async()=>{
  const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;
  f.options.authorize=async()=>{throw new Error('PRIVATE_REVOKED');};await assert.rejects(f.owner.send('3.nop;'));
  assert.equal(f.sockets[0].bytes.length,before);assert.equal(f.owner.state,'DENIED');await f.owner.close();
  const g=fixture();await g.owner.connect();g.options.revoked=true;g.sockets[0].push(frame('3.nop;'));await tick();assert.deepEqual(g.messages,[]);await g.owner.close();
});
test('queued message capacity is finite and cannot grow while private authorization is pending',async()=>{
  const f=fixture();await f.owner.connect();let release;f.options.authorize=()=>new Promise(resolve=>{release=resolve;});
  const pending=Array.from({length:4},()=>f.owner.send('3.nop;'));const rejects=pending.map(value=>assert.rejects(value));await tick();
  await assert.rejects(f.owner.send('3.nop;'));release();await Promise.all(rejects);await f.owner.close();
});

test('ordinary upstream display burst remains ordered with valid slow native authorization',{timeout:10000},async()=>{
  const f=fixture();await f.owner.connect();
  const texts=['4.sync,1.1;','4.sync,1.2;','4.sync,1.3;'];
  f.options.authorize=()=>new Promise(resolve=>setTimeout(resolve,1700));
  try{
    f.sockets[0].push(Buffer.concat(texts.map(frame)));
    await new Promise(resolve=>setTimeout(resolve,5500));
    assert.equal(f.owner.state,'OPEN');
    assert.equal(f.messages.join(''),texts.join(''));
  }finally{await f.owner.close();}
});
test('pending display batches retain byte bounds and exact stream order',async()=>{
  const f=fixture();await f.owner.connect();
  const texts=Array.from({length:5},(_,i)=>'4.text,10000.'+String(i).repeat(10000)+';');
  const largeFrame=text=>{const data=Buffer.from(text),header=Buffer.from([0x81,126,0,0]);header.writeUInt16BE(data.length,2);return Buffer.concat([header,data]);};
  f.sockets[0].push(Buffer.concat(texts.map(largeFrame)));await tick();await tick();
  assert.equal(f.owner.state,'OPEN');assert.equal(f.messages.join(''),texts.join(''));
  assert.ok(f.messages.every(text=>Buffer.byteLength(text)<=65536));await f.owner.close();
});
test('display batching does not absorb a ping boundary or grow without a frame bound',async()=>{
  const f=fixture();await f.owner.connect();
  f.sockets[0].push(Buffer.concat([frame('4.sync,1.1;'),Buffer.from([0x89,1,42]),frame('4.sync,1.2;')]));await tick();await tick();
  assert.deepEqual(f.messages,['4.sync,1.1;','4.sync,1.2;']);assert.equal(f.owner.state,'OPEN');await f.owner.close();
  const g=fixture();await g.owner.connect();g.sockets[0].push(Buffer.concat(Array.from({length:49},()=>frame('3.nop;'))));await tick();
  assert.equal(g.owner.state,'DENIED');assert.deepEqual(g.messages,[]);await g.owner.close();
});
test('joining later display data cannot rebase the first queued arrival deadline',async()=>{
  const f=fixture();await f.owner.connect();const before=f.events.length;
  f.options.authorize=async()=>{f.advance(30000);};
  f.sockets[0].emit('data',frame('4.sync,1.1;'));f.advance(29000);f.sockets[0].emit('data',frame('4.sync,1.2;'));await tick();
  assert.deepEqual(f.events.slice(before).filter(event=>event[0]==='authorize').map(event=>event[1]),[1000]);
  assert.equal(f.owner.state,'DENIED');assert.deepEqual(f.messages,[]);await f.owner.close();
});
test('upstream reading resumes after a concurrent input drains the shared native authorization queue',async()=>{
  const f=fixture();await f.owner.connect();let release,write;
  f.options.message=()=>{
    f.options.message=null;
    f.options.authorize=()=>new Promise(resolve=>{release=resolve;});
    write=f.owner.send('3.nop;');
  };
  try{
    f.sockets[0].push(frame('3.nop;'));await tick();
    assert.equal(typeof release,'function');assert.deepEqual(f.messages,['3.nop;']);
    f.options.authorize=null;release();await write;await tick();
    f.sockets[0].push(frame('4.sync,1.1;'));await tick();
    assert.deepEqual(f.messages,['3.nop;','4.sync,1.1;']);
    assert.equal(f.owner.state,'OPEN');
  }finally{release?.();await f.owner.close();}
});
test('caller deadlines are uncoerced and original absolute handshake budget cannot be rebased',async()=>{
  for(const value of [0,99,5001,Infinity,NaN,'5000',null]){const f=fixture();await assert.rejects(f.owner.connect(value));assert.equal(f.sockets.length,0);}
  const f=fixture();let calls=0;f.options.authorize=async()=>{if(++calls===2)f.advance(1000);};
  await assert.rejects(f.owner.connect(1000));assert.ok(f.sockets.every(socket=>socket.bytes.length===0));await f.owner.close();
});
test('normal immediate upstream tunnel UUID data is retained until final native authorization before forwarding',async()=>{
  const f=fixture();f.options.early=true;let calls=0,release,entered;
  const waiting=new Promise(resolve=>{entered=resolve;});
  f.options.authorize=async()=>{if(++calls===3){entered();await new Promise(resolve=>{release=resolve;});}};
  const opening=f.owner.connect();await waiting;await tick();assert.deepEqual(f.messages,[]);release();await opening;await tick();assert.equal(f.owner.state,'OPEN');
  assert.deepEqual(f.messages,['0.,36.33333333-3333-4333-8333-333333333333;']);await f.owner.close();
});
test('malformed TLS peers and malformed or duplicate websocket response headers cannot become ready',async()=>{
  for(const change of [{protocol:'TLSv1.1'},{protocol:null},{raw:null},{raw:Buffer.alloc(0)},{raw:Buffer.alloc(16385)},
    {badAccept:true},{extraHeaders:'Sec-WebSocket-Protocol: guacamole\r\n'},{extraHeaders:'Connection: Upgrade\r\n'}]){
    const f=fixture();Object.assign(f.options,change);await assert.rejects(f.owner.connect());assert.notEqual(f.owner.state,'OPEN');assert.deepEqual(f.messages,[]);await f.owner.close();
  }
});
test('a parent deadline exhausted inside actual request construction prevents every private upgrade byte',async()=>{
  const f=fixture(),original=http.request;let calls=0,constructions=0;f.options.authorize=async()=>{if(++calls===2)f.advance(4890);};
  http.request=(...args)=>{constructions++;const result=original(...args);f.advance(5010);return result;};
  try{await assert.rejects(f.owner.connect(5000,()=>{if(f.clock>=5000)throw new Error('PARENT_EXPIRED');return 5000-f.clock;}));assert.equal(constructions,1);assert.equal(f.sockets[0].bytes.length,0);}
  finally{http.request=original;await f.owner.close();}
});
test('a stalled native authorization times out and can never connect or send after its late result',{timeout:12000},async()=>{
  const f=fixture();let release;f.options.authorize=()=>new Promise(resolve=>{release=resolve;});
  await assert.rejects(f.owner.connect());assert.equal(f.sockets.length,0);release();await tick();assert.equal(f.sockets.length,0);await f.owner.close();
  const g=fixture();await g.owner.connect();const bytes=g.sockets[0].bytes.length;
  g.options.authorize=()=>new Promise(resolve=>{release=resolve;g.advance(5000);});await assert.rejects(g.owner.send('4.sync,1.1;'));
  // Core's own sign of life is all that went out meanwhile.
  release();await tick();assert.deepEqual(await clientMessages(g.sockets[0].bytes.subarray(bytes)),['3.nop;']);await g.owner.close();
});
test('downstream output receives the same original effect fence and cannot forward after a delayed callback',async()=>{
  const f=fixture();await f.owner.connect();f.options.message=async fence=>{f.advance(30000);fence();};
  f.sockets[0].push(frame('3.nop;'));await tick();assert.deepEqual(f.messages,[]);assert.equal(f.owner.state,'DENIED');await f.owner.close();
});
test('native denial after pin or after HTTP101 cannot publish a connection or forward retained early data',async()=>{
  for(const rejectAt of [2,3]){
    const f=fixture();f.options.early=true;let calls=0;f.options.authorize=async()=>{if(++calls===rejectAt)throw new Error('PRIVATE_REVOKED');};
    await assert.rejects(f.owner.connect());assert.deepEqual(f.messages,[]);assert.equal(f.sockets.length,1);
    if(rejectAt===2)assert.equal(f.sockets[0].bytes.length,0);await f.owner.close();
  }
});
test('automatic pongs are disabled and an upstream ping gets no response before current native authorization',async()=>{
  const f=fixture();await f.owner.connect();let release;f.options.authorize=()=>new Promise(resolve=>{release=resolve;});
  const before=f.sockets[0].bytes.length;f.sockets[0].push(Buffer.concat([Buffer.from([0x89,3]),Buffer.from('pin')]));await tick();
  assert.equal(f.sockets[0].bytes.length,before);release();await tick();assert.equal(f.sockets[0].bytes[before]&15,10);await f.owner.close();
});
test('binary or oversized inbound framing cannot reach a downstream callback',async()=>{
  for(const bytes of [Buffer.from([0x82,0]),Buffer.from([0x81,127,0,0,0,0,0,1,0,1])]){
    const f=fixture();await f.owner.connect();f.sockets[0].push(bytes);await tick();assert.deepEqual(f.messages,[]);assert.equal(f.owner.state,'DENIED');await f.owner.close();
  }
});
test('an asynchronous failure notification rejection is owned and cannot escape Core as an unhandled rejection',async()=>{
  const f=fixture();await f.owner.connect();f.options.failure=async()=>{throw new Error('PRIVATE_ASYNC_NOTIFICATION');};
  f.owner.deny();await tick();assert.equal(f.owner.state,'DENIED');assert.equal(f.events.filter(value=>value[0]==='failure').length,1);await f.owner.close();
});
test('automatic vendor close and protocol-error frames cannot bypass the revoked socket output latch',async()=>{
  for(const bytes of [Buffer.from([0x88,2,0x03,0xe8]),Buffer.from([0x83,0])]){
    const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;f.options.revoked=true;
    f.sockets[0].push(bytes);await tick();assert.equal(f.sockets[0].bytes.length,before);assert.equal(f.sockets[0].destroyed,true);
    assert.notEqual(f.owner.state,'OPEN');await f.owner.close();
  }
});
test('connection publication fences the original deadline after clearing its handshake timer',async()=>{
  const f=fixture(),original=globalThis.clearTimeout;let calls=0,armed=false;
  f.options.authorize=async()=>{if(++calls===3)armed=true;};
  globalThis.clearTimeout=timer=>{const result=original(timer);if(armed)f.advance(5000);return result;};
  try{await assert.rejects(f.owner.connect());assert.equal(f.clock,5000);assert.notEqual(f.owner.state,'OPEN');}
  finally{globalThis.clearTimeout=original;await f.owner.close();}
});
test('a throwing websocket termination cannot skip destruction of the retained request socket and agent',async()=>{
  const f=fixture();await f.owner.connect();const original=WebSocket.prototype.terminate;
  WebSocket.prototype.terminate=function(){throw new Error('PRIVATE_TERMINATE');};
  try{f.owner.deny();assert.equal(f.owner.state,'HOLD');assert.equal(f.sockets[0].destroyed,true);}
  finally{WebSocket.prototype.terminate=original;await f.owner.close();}
  assert.equal(f.owner.state,'CLOSED');
});
test('HTTP101 does not retain handshake write permission while final native authorization is pending',async()=>{
  for(const bytes of [Buffer.from([0x88,2,0x03,0xe8]),Buffer.from([0x83,0])]){
    const f=fixture();let calls=0,entered,release;const waiting=new Promise(resolve=>{entered=resolve;});
    f.options.authorize=async()=>{if(++calls===3){entered();await new Promise(resolve=>{release=resolve;});}};
    const opening=f.owner.connect();await waiting;const before=f.sockets[0].bytes.length;
    f.sockets[0].push(bytes);await tick();assert.equal(f.sockets[0].bytes.length,before);assert.equal(f.sockets[0].destroyed,true);
    const rejected=assert.rejects(opening);release();await rejected;await f.owner.close();
  }
});


test('a send preserves the parent deadline across native authorization and the actual socket write',async()=>{
  const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;
  f.options.authorize=async()=>f.advance(200);
  await assert.rejects(f.owner.send('3.nop;',5000,()=>{if(f.clock>=200)throw new Error('ORIGINAL_PARENT_EXPIRED');return 200-f.clock;}));
  assert.equal(f.sockets[0].bytes.length,before);await f.owner.close();
  const g=fixture();await g.owner.connect();const bytes=g.sockets[0].bytes.length;let fences=0;
  await assert.rejects(g.owner.send('3.nop;',1000,()=>{if(++fences>=5)throw new Error('LAST_WRITE_FENCE_EXPIRED');return 1000;}));
  assert.equal(g.sockets[0].bytes.length,bytes);await g.owner.close();
});

test('send rejects malformed original budgets and fences before any payload byte',async()=>{
  for(const [budget,fence] of [[99,()=>5000],[5001,()=>5000],['5000',()=>5000],[5000,null],[5000,()=>NaN],[5000,()=>5001]]){
    const f=fixture();await f.owner.connect();const before=f.sockets[0].bytes.length;
    await assert.rejects(f.owner.send('3.nop;',budget,fence));assert.equal(f.sockets[0].bytes.length,before);await f.owner.close();
  }
});


test('send publication checks its original deadline after outer queue timer cleanup',async()=>{
  const f=fixture();await f.owner.connect();const original=globalThis.clearTimeout;let cleared=0;
  globalThis.clearTimeout=timer=>{const result=original(timer);if(++cleared===2)f.advance(5000);return result;};
  try{await assert.rejects(f.owner.send('3.nop;'));assert.equal(f.owner.state,'DENIED');}
  finally{globalThis.clearTimeout=original;await f.owner.close();}
});
