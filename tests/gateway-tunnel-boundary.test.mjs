// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough,Duplex} from 'node:stream';
import {EventEmitter} from 'node:events';
import {createGatewayTunnelBoundary} from '../src/gateway-tunnel-boundary.mjs';
const id='33333333-3333-4333-8333-333333333333';
const channel='55555555-5555-4555-8555-555555555555';
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(){
  let clock=0;const effects=[],options={},bridges=[];
  const registry={async authorize(context,session,remaining){effects.push(['auth',context,session,remaining]);if(context.principal.sid!==principal.sid)throw new Error('FOREIGN');if(options.auth)await options.auth();}};
  const createBridge=()=>{
    effects.push(['factory']);if(options.factory)options.factory();
    const bridge={state:'NEW',assertLive(){if(bridge.state==='HOLD')throw new Error('REVOKED');},
      async connectHttp(context,remaining,left){effects.push(['connect',remaining]);bridge.state='HTTP';left();if(options.connect)await options.connect();},
      async read(context,value,remaining,left){effects.push(['read',value,remaining]);return {sequence:1,messages:['3.nop;'],assertOutput:()=>{effects.push(['fence']);left();}};},
      async write(context,value,remaining,left){effects.push(['write',value,remaining]);return {accepted:value.sequence,assertOutput:()=>left()};},
      async connectWebSocket(context,leg,remaining,left){effects.push(['connect-ws',remaining]);bridge.state='WEBSOCKET';left();if(options.connectWebSocket)await options.connectWebSocket(left);},
      async authorizeWebSocket(remaining){effects.push(['ws-auth',remaining]);},async sendWebSocket(data,remaining,left){effects.push(['ws-send',data,remaining]);left();},
      deny(){effects.push(['deny']);bridge.state='HOLD';},
    };bridges.push(bridge);return bridge;
  };
  const createBrowserLeg=value=>{effects.push(['leg',value]);return {async accept(remaining,left){effects.push(['accept',remaining]);left();if(options.accept)await options.accept();},async close(){effects.push(['close-leg']);}};};
  const boundary=createGatewayTunnelBoundary({registry,createBridge,createBrowserLeg,now:()=>clock});
  function request(operation,value={},change={}){
    const req=new PassThrough({autoDestroy:false});Object.assign(req,{method:'POST',url:`/api/managed-rdp/sessions/${id}/${operation}`,hyperwatchUser:{...principal},hyperwatchAuthenticatedAt:clock,
      rawHeaders:['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=SYNTHETIC','Content-Type','application/json'],complete:false},change);
    const res=new EventEmitter();Object.assign(res,{destroyed:false,headersSent:false,writableFinished:false,
      writeHead(status,headers){res.status=status;res.headers=headers;res.headersSent=true;if(options.headers)options.headers();},
      end(data){res.data=data;res.writableFinished=true;res.emit('finish');},destroy(){res.destroyed=true;res.emit('close');}});
    if(value && typeof value==='object' && !Array.isArray(value) && !Buffer.isBuffer(value))value={channel,...value};
    const pending=boundary.http(req,res);if(!options.stall)queueMicrotask(()=>{req.complete=true;req.end(Buffer.isBuffer(value)?value:JSON.stringify(value));});return {req,res,pending};
  }
  function upgrade(change={}){
    const req={method:'GET',url:`/api/managed-rdp/sessions/${id}/websocket?`,hyperwatchUser:{...principal},hyperwatchAuthenticatedAt:clock,
      rawHeaders:['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=SYNTHETIC'],...change};
    const socket=new EventEmitter();Object.assign(socket,{destroyed:false,destroy(){if(!socket.destroyed){socket.destroyed=true;socket.emit('close');}}});
    return {socket,pending:boundary.upgrade(req,socket,Buffer.alloc(0),options.budget)};
  }
  return {boundary,request,upgrade,effects,options,bridges,advance(value){clock=value;}};
}

test('transport routes are dormant and use only a source-owned bridge for connect read and write',async()=>{
  const f=fixture();assert.equal(await f.boundary.http({url:'/api/status'},{}),false);
  assert.equal(f.boundary.retainedBridgeCount,0);for(const [method,value] of [['connect',{}],['read',{ack:0}],['write',{sequence:1,data:'3.nop;'}]]){
    const x=f.request(method,value);await x.pending;assert.equal(x.res.status,200);assert.equal(x.res.headers['cache-control'],'no-store');
  }
  assert.equal(f.bridges.length,1);assert.equal(f.effects.filter(value=>value[0]==='connect').length,1);
  assert.ok(f.effects.some(value=>value[0]==='fence'));
});

test('duplicate headers arbitrary queries wrong methods and transfer encoding cannot create a bridge',async()=>{
  for(const change of [{method:'GET'},{url:`/api/managed-rdp/sessions/${id}/connect?`},
    {rawHeaders:['Origin','https://hyperwatch.test','Origin','foreign','Cookie','x','Content-Type','application/json']},
    {rawHeaders:['Origin','https://hyperwatch.test','Cookie','x','Content-Type','application/json','Transfer-Encoding','chunked']}]){
    const f=fixture(),x=f.request('connect',{},change);await x.pending;assert.equal(x.res.status,403);assert.equal(f.bridges.length,0);
  }
});

test('read and write cannot implicitly create or adopt a missing transport',async()=>{
  for(const operation of ['read','write']){const f=fixture(),x=f.request(operation);await x.pending;assert.equal(x.res.status,403);assert.equal(f.bridges.length,0);}
});

test('actual authentication timestamps and immutable principals are captured before the body completes',async()=>{
  const f=fixture();f.options.stall=true;const x=f.request('connect');x.req.hyperwatchUser.sid='FOREIGN_AFTER_CAPTURE';f.advance(1500);x.req.complete=true;x.req.end(JSON.stringify({channel}));await x.pending;
  assert.equal(x.res.status,200);const auth=f.effects.find(value=>value[0]==='auth');assert.equal(auth[1].authenticatedAt,0);assert.equal(auth[1].principal.sid,principal.sid);
  assert.ok(Object.isFrozen(auth[1].principal));assert.equal(f.effects.find(value=>value[0]==='connect')[1],3500);
});

test('body bytes declared lengths invalid JSON and missing proof cannot reach a private bridge',async()=>{
  for(const [value,change] of [[{padding:'x'.repeat(129)},{}],[Buffer.from([255]),{}],[[],{}],[{}, {hyperwatchAuthenticatedAt:undefined}],
    [{},{rawHeaders:['Origin','https://hyperwatch.test','Cookie','x','Content-Type','application/json','Content-Length','1']}]]){
    const f=fixture(),x=f.request('connect',value,change);await x.pending;assert.equal(x.res.status,403);assert.equal(f.bridges.length,0);
  }
});

test('HTTP body parse time and response serialization preserve the same original five-second deadline',async()=>{
  const f=fixture();f.options.stall=true;const x=f.request('connect');f.advance(4901);x.req.complete=true;x.req.end('{}');await x.pending;
  assert.equal(x.res.status,503);assert.equal(f.bridges.length,0);
  const g=fixture();const connected=g.request('connect');await connected.pending;g.options.headers=()=>g.advance(5000);
  const read=g.request('read',{ack:0});await read.pending;assert.equal(read.res.destroyed,true);assert.equal(read.res.data,undefined);
});

test('HTTP connect retry retains one opening and lost response cannot create a second upstream',async()=>{
  const f=fixture(),wait=deferred();f.options.connect=()=>wait.promise;
  const first=f.request('connect');await tick();first.res.destroy();const retry=f.request('connect');await tick();
  assert.equal(f.bridges.length,1);assert.equal(f.effects.filter(value=>value[0]==='connect').length,1);wait.resolve();await Promise.all([first.pending,retry.pending]);
  assert.equal(retry.res.status,200);assert.equal(f.bridges.length,1);
});

test('HTTP and WebSocket modes cannot adopt each other or open a second browser leg',async()=>{
  const f=fixture(),http=f.request('connect');await http.pending;const denied=f.upgrade();await denied.pending;
  assert.equal(denied.socket.destroyed,true);assert.equal(f.bridges[0].state,'HTTP');assert.equal(f.effects.some(value=>value[0]==='leg'),false);
  const g=fixture(),ws=g.upgrade();await ws.pending;const fallback=g.request('connect');await fallback.pending;assert.equal(fallback.res.status,403);
  const second=g.upgrade();await second.pending;assert.equal(second.socket.destroyed,true);assert.equal(g.effects.filter(value=>value[0]==='leg').length,1);assert.equal(g.bridges[0].state,'WEBSOCKET');
});

test('a lost HTTP101 cannot permit fallback or discard the exact browser leg',async()=>{
  const f=fixture();f.options.accept=async()=>{throw new Error('LOST_HTTP101');};const ws=f.upgrade();await ws.pending;
  assert.equal(ws.socket.destroyed,true);assert.equal(f.bridges[0].state,'HOLD');assert.equal(f.effects.filter(value=>value[0]==='close-leg').length,1);
  const retry=f.request('connect');await retry.pending;assert.equal(retry.res.status,403);assert.equal(f.bridges.length,1);
});

test('sequential WebSocket setup stages can exceed five seconds in total within the original ingress deadline',async()=>{
  for(const deadline of [9000,6000]){
    const f=fixture();f.options.budget={deadline,assertAdmitted(){}};
    f.options.auth=async()=>f.advance(800);
    f.options.connectWebSocket=async left=>{assert.ok(left()<=5000);f.advance(4300);assert.ok(left()<=5000);};
    f.options.accept=async()=>f.advance(6500);
    const ws=f.upgrade();await ws.pending;
    assert.equal(ws.socket.destroyed,deadline===6000);
    assert.equal(f.effects.find(value=>value[0]==='auth')[3],5000);
    assert.ok(f.effects.find(value=>value[0]==='accept')[1]<=5000);
  }
});

test('foreign authenticated owners cannot access or revoke an existing bridge',async()=>{
  const f=fixture(),first=f.request('connect');await first.pending;const foreign=f.request('read',{ack:0},{hyperwatchUser:{...principal,sid:'FOREIGN'}});await foreign.pending;
  assert.equal(foreign.res.status,403);assert.equal(f.bridges[0].state,'HTTP');assert.equal(f.effects.filter(value=>value[0]==='deny').length,0);
});

test('socket loss during pending upgrade authorization is owned and cannot create a live transport later',async()=>{
  const f=fixture(),wait=deferred();f.options.auth=()=>wait.promise;const x=f.upgrade();x.socket.emit('error',new Error('LOST'));
  wait.resolve();await x.pending;assert.equal(x.socket.destroyed,true);assert.equal(f.effects.filter(value=>value[0]==='leg').length,0);
});


test('actual bridge and HTTP adapter compose with replay-safe input and private UUID rewriting',async()=>{
  let revoked=false,sends=0,owner=null;const privateId='44444444-4444-4444-8444-444444444444';
  const live=()=>{if(revoked)throw new Error('REVOKED');};
  const registry={
    async authorize(context){live();if(context.principal.sid!==principal.sid || context.origin!=='https://hyperwatch.test' || context.cookie!=='__Host-HyperWatchGateway=BOUND')throw new Error('FOREIGN');},
    ownTunnel(context,session,resource){owner=resource;return {assertLive:live,assertFresh:live,clock:()=>0,pausedMilliseconds:()=>0,async authorize(){live();},revoke(){revoked=true;}};},
    createUpstream(context,session,callbacks){return {async connect(remaining,left){left();await callbacks.onMessage('0.,36.'+privateId+';3.nop;',left);},
      async send(data,remaining,left){left();assert.equal(data,'3.nop;');sends++;},deny(){},async close(){}};},
  };
  const boundary=createGatewayTunnelBoundary({registry,now:()=>0});
  const run=async(operation,value)=>{
    const req=new PassThrough({autoDestroy:false});Object.assign(req,{method:'POST',url:`/api/managed-rdp/sessions/${id}/${operation}`,hyperwatchUser:principal,hyperwatchAuthenticatedAt:0,
      rawHeaders:['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=BOUND','Content-Type','application/json'],complete:false});
    const res=new EventEmitter();Object.assign(res,{headersSent:false,destroyed:false,writableFinished:false,
      writeHead(status){res.status=status;res.headersSent=true;},end(data){res.data=data;res.writableFinished=true;res.emit('finish');},destroy(){res.destroyed=true;res.emit('close');}});
    const pending=boundary.http(req,res);req.complete=true;req.end(JSON.stringify({channel,...value}));await pending;return res;
  };
  const connected=await run('connect',{});assert.equal(connected.status,200);const first=await run('read',{ack:0});assert.equal(first.status,200);
  assert.deepEqual(JSON.parse(first.data),{sequence:1,messages:['0.,36.'+id+';3.nop;']});assert.equal(first.data.includes(privateId),false);
  for(let i=0;i<2;i++){const sent=await run('write',{sequence:1,data:'3.nop;'});assert.equal(sent.status,200);assert.deepEqual(JSON.parse(sent.data),{accepted:1});}
  assert.equal(sends,1);const wrong=await run('write',{sequence:1,data:'CHANGED'});assert.equal(wrong.status,403);assert.equal(sends,1);
  await owner.close();
});


test('actual bridge and browser leg preserve a full startup FIFO across upgrade and backpressure',async()=>{
  let callbacks,resource,revoked=false;const wait=deferred();
  const live=()=>{if(revoked)throw new Error('REVOKED');};
  const registry={async authorize(){live();},
    ownTunnel(context,session,owner){resource=owner;return {assertLive:live,assertFresh:live,clock:()=>0,pausedMilliseconds:()=>0,async authorize(){live();},revoke(){revoked=true;}};},
    createUpstream(context,session,handlers){callbacks=handlers;return {async connect(){await wait.promise;},async send(){},deny(){},async close(){}};},
  };
  class Socket extends Duplex{
    constructor(){super();this.bytes=Buffer.alloc(0);}_read(){}_write(data,encoding,done){this.bytes=Buffer.concat([this.bytes,data]);done();}
    setTimeout(){return this;}setNoDelay(){return this;}
  }
  const socket=new Socket(),boundary=createGatewayTunnelBoundary({registry,now:()=>0});
  const req={method:'GET',url:`/api/managed-rdp/sessions/${id}/websocket?`,hyperwatchUser:principal,hyperwatchAuthenticatedAt:0,
    rawHeaders:['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=BOUND','Upgrade','websocket','Connection','Upgrade',
      'Sec-WebSocket-Key',Buffer.alloc(16).toString('base64'),'Sec-WebSocket-Version','13','Sec-WebSocket-Protocol','guacamole']};
  const opening=boundary.upgrade(req,socket,Buffer.alloc(0));await tick();
  const initial='0.,36.44444444-4444-4444-8444-444444444444;';
  await callbacks.onMessage(initial+'x'.repeat(65536-initial.length),live);for(let i=0;i<3;i++)await callbacks.onMessage(String(i).repeat(65536),live);
  const producer=callbacks.onMessage('FIFTH',live);wait.resolve();await opening;await producer;
  assert.equal(socket.destroyed,false);assert.ok(socket.bytes.includes(Buffer.from('FIFTH')));assert.equal(socket.bytes.includes(Buffer.from('44444444-4444-4444-8444-444444444444')),false);
  assert.ok(socket.bytes.indexOf(Buffer.from('FIFTH'))>socket.bytes.indexOf(Buffer.from('2'.repeat(65536))));
  await resource.close();assert.equal(socket.destroyed,true);
});


test('an HTTP page channel permits retries but a different page cannot connect read write or reset dedup state',async()=>{
  const f=fixture(),first=f.request('connect');await first.pending;const before=f.effects.length;
  const other='66666666-6666-4666-8666-666666666666';
  for(const [operation,value] of [['connect',{}],['read',{ack:0}],['write',{sequence:1,data:'3.nop;'}]]){
    const x=f.request(operation,{channel:other,...value});await x.pending;assert.equal(x.res.status,403);
  }
  assert.equal(f.effects.slice(before).every(value=>value[0]==='auth'),true);assert.equal(f.bridges.length,1);assert.equal(f.bridges[0].state,'HTTP');
  const retry=f.request('connect');await retry.pending;assert.equal(retry.res.status,200);assert.equal(f.effects.filter(value=>value[0]==='connect').length,1);
});

test('malformed page channels reject before a factory and unauthorized callers cannot reserve a channel',async()=>{
  for(const invalid of [undefined,null,1,'x',channel.toUpperCase().replace('5555','AAAA'),channel+'x']){
    const f=fixture(),x=f.request('connect',{channel:invalid});await x.pending;assert.equal(x.res.status,403);assert.equal(f.boundary.retainedBridgeCount,0);assert.equal(f.bridges.length,0);
  }
  const f=fixture(),foreign=f.request('connect',{channel:'66666666-6666-4666-8666-666666666666'},{hyperwatchUser:{...principal,sid:'FOREIGN'}});await foreign.pending;
  assert.equal(foreign.res.status,403);assert.equal(f.boundary.retainedBridgeCount,0);const actual=f.request('connect');await actual.pending;assert.equal(actual.res.status,200);
});

test('the first page channel is reserved before a reentrant bridge factory can attempt another channel',async()=>{
  const f=fixture();let competing;f.options.factory=()=>{assert.equal(f.boundary.retainedBridgeCount,1);competing=f.request('connect',{channel:'66666666-6666-4666-8666-666666666666'});};
  const first=f.request('connect');await first.pending;await competing.pending;assert.equal(first.res.status,200);assert.equal(competing.res.status,403);
  assert.equal(f.effects.filter(value=>value[0]==='factory').length,1);assert.equal(f.bridges.length,1);
});

test('a failed bridge factory keeps its exact reserved channel and cannot implicitly construct a replacement',async()=>{
  const f=fixture();f.options.factory=()=>{throw new Error('UNKNOWN_CONSTRUCTION');};
  for(let i=0;i<2;i++){const x=f.request('connect');await x.pending;assert.equal(x.res.status,403);}
  assert.equal(f.effects.filter(value=>value[0]==='factory').length,1);assert.equal(f.boundary.retainedBridgeCount,1);
});


test('a parsed channel is captured before authorization and cannot be changed during its await',async()=>{
  const f=fixture();let parsed=null;const original=JSON.parse;
  JSON.parse=function(...args){const value=Reflect.apply(original,this,args);if(value?.channel===channel && parsed===null)parsed=value;return value;};
  f.options.auth=async()=>{if(parsed)parsed.channel='66666666-6666-4666-8666-666666666666';};
  try{const first=f.request('connect');await first.pending;assert.equal(first.res.status,200);}
  finally{JSON.parse=original;f.options.auth=null;}
  const retry=f.request('connect');await retry.pending;assert.equal(retry.res.status,200);
  const changed=f.request('connect',{channel:'66666666-6666-4666-8666-666666666666'});await changed.pending;assert.equal(changed.res.status,403);
  assert.equal(f.effects.filter(value=>value[0]==='connect').length,1);
});
