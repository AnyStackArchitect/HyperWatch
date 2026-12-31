// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {Duplex} from 'node:stream';
import {createGatewayCoreOwner} from '../src/gateway-core-owner.mjs';
import {createGatewayTunnelBoundary} from '../src/gateway-tunnel-boundary.mjs';
import {readFile} from 'node:fs/promises';
import {createGatewayServerBinding,startGatewayServerBinding,isInstalledGatewayServerBinding,gatewayStopMilliseconds} from '../src/gateway-server-binding.mjs';
import {createApplicationRequestAuthenticator} from '../src/application-request-auth.mjs';
import {accessPolicy,roleAtLeast} from '../src/auth.mjs';
import {createPrivilegedActionAudit} from '../src/privileged-action-audit.mjs';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
test('injected owners and copied status cannot become installed policy admission',async()=>{
  const owner={state:'RUNNING',async start(){},async stop(){},observeAuthenticated(){},handleHttp(){},handleUpgrade(){}};
  const binding=createGatewayServerBinding({owner});await binding.start();
  assert.equal(binding.state,'RUNNING');assert.equal(binding.installedRuntimeAvailable,false);
  assert.equal(isInstalledGatewayServerBinding(binding),false);
  assert.equal(isInstalledGatewayServerBinding({...binding,installedRuntimeAvailable:true}),false);
  for(const value of [null,{},true,'RUNNING'])assert.equal(isInstalledGatewayServerBinding(value),false);
  await binding.stop();
});
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\operator',role:'Operator',authType:'windows'};
const session='11111111-1111-4111-8111-111111111111';
class Socket extends EventEmitter{
  destroyed=false;writable=true;bytes=[];confirmClose=true;
  end(bytes){this.bytes.push(bytes);}
  destroy(){this.destroyed=true;if(this.confirmClose)queueMicrotask(()=>this.emit('close'));}
}
const request=(method='GET',url=`/api/managed-rdp/sessions/${session}/websocket`)=>({method,url,socket:{remoteAddress:'127.0.0.1'},headers:{'x-user':'ATTACKER'},hyperwatchUser:{name:'FORGED',role:'Admin'},hyperwatchAuthenticatedAt:9999});
function fixture(){
  const events=[],options={time:0};let binding;
  const owner={async start(){events.push('start');if(options.start)await options.start();},stop(){events.push('deny');options.stopSync?.();return options.stop?.()??Promise.resolve();},
    observeAuthenticated(req){events.push(['observe',req.hyperwatchUser.role,req.hyperwatchAuthenticatedAt]);},async handleHttp(req){events.push(['http',req.hyperwatchUser.role]);return true;},
    async handleUpgrade(req,socket){events.push(['upgrade',req.hyperwatchUser.role,req.hyperwatchAuthenticatedAt]);if(options.upgrade)await options.upgrade();socket.end('HTTP/1.1 101 Switching Protocols\r\n\r\n');return true;}};
  binding=createGatewayServerBinding({owner,now:()=>options.time});
  const authenticate=createApplicationRequestAuthenticator({authenticator:{async authenticate(){events.push('authenticate');if(options.authenticate)return options.authenticate();return {ok:true,user:{...principal,role:options.role??'Operator'},freshAuthentication:true};}},
    observeAuthenticated:req=>binding.observeAuthenticated(req),now:()=>options.time,audit:event=>events.push(event.eventType),log:{warn(){}}});
  return {binding,owner,events,options,authenticate:req=>authenticate(req,new URL(req.url,'http://localhost'))};
}
const response=()=>({headersSent:false,writeHead(status,headers){this.status=status;this.headers=headers;},end(body){this.body=body;}});

test('failed production startup waits for retained owner cleanup and preserves uncertain closure',async()=>{
  for(const closeFails of [false,true]){
    const f=fixture(),close=deferred();f.options.start=async()=>{throw new Error('OWNED_START_FAILURE');};f.options.stop=()=>close.promise;
    let settled=false;const attempt=startGatewayServerBinding(f.binding).finally(()=>{settled=true;});
    const rejected=assert.rejects(attempt,error=>closeFails?error instanceof AggregateError && error.errors.length===2:error.code==='GW_SERVER_BINDING_REJECTED');
    await tick();assert.equal(settled,false);assert.ok(f.events.includes('deny'));
    if(closeFails)close.reject(new Error('OWNED_CLOSE_UNCERTAIN'));else close.resolve();
    await rejected;assert.equal(f.binding.state,closeFails?'HOLD':'CLOSED');
  }
});

test('production default binding stays unavailable and never requires an owner or native dependency',async()=>{
  const binding=createGatewayServerBinding();assert.equal(binding.state,'UNAVAILABLE');const first=binding.start();assert.equal(binding.start(),first);await first;
  binding.observeAuthenticated(request());const res=response();assert.equal(await binding.handleHttp(request('POST','/api/managed-rdp/sessions'),res),true);assert.equal(res.status,503);
  assert.equal(await binding.handleHttp(request('GET','/api/clusters'),response()),false);
  const socket=new Socket();let authenticated=0;await binding.handleUpgrade(request(),socket,Buffer.alloc(0),async req=>{authenticated++;req.hyperwatchUser=principal;return {ok:true};});await tick();
  assert.equal(authenticated,1);assert.match(socket.bytes.join(''),/503 Service Unavailable/);assert.ok(!socket.bytes.join('').includes('101'));await binding.stop();assert.equal(binding.state,'CLOSED');
});

test('actual shared authentication replaces forged identity and observes demotion before audit or generic role rejection',async()=>{
  const f=fixture();await f.binding.start();f.options.role='Reader';const req=request('POST','/api/managed-rdp/sessions');
  await f.authenticate(req);assert.deepEqual(f.events.slice(1),['authenticate',['observe','Reader',0],'authentication.succeeded']);
  assert.equal(roleAtLeast(req.hyperwatchUser.role,accessPolicy(req.method,req.url).requiredRole),false);
  assert.ok(!f.events.some(x=>Array.isArray(x)&&x[0]==='http'));await f.binding.stop();
});

test('failed authentication never refreshes current authority or dispatches an upgrade',async()=>{
  for(const status of [401,403,503]){
    const f=fixture();await f.binding.start();f.options.authenticate=async()=>({ok:false,status,reason:'DENIED'});const socket=new Socket();
    await f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate);await tick();assert.equal(f.events.filter(x=>Array.isArray(x)).length,0);assert.ok(!socket.bytes.join('').includes('101'));await f.binding.stop();
  }
});

test('every real upgrade request independently authenticates before observed proof and owned boundary dispatch',async()=>{
  const f=fixture();await f.binding.start();
  for(let n=0;n<2;n++){const socket=new Socket();f.options.time=n;await f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate);assert.match(socket.bytes[0],/101/);socket.destroy();await tick();}
  assert.equal(f.events.filter(x=>x==='authenticate').length,2);assert.deepEqual(f.events.filter(x=>Array.isArray(x)),[['observe','Operator',0],['upgrade','Operator',0],['observe','Operator',1],['upgrade','Operator',1]]);await f.binding.stop();
});

test('explicit access policy permits same-owner cleanup and proof evaluation after role loss, while issuance requires Operator',()=>{
  for(const path of ['browser','heartbeat','signoff',`sessions/${session}/end`,`sessions/${session}/view`,`sessions/${session}/renew`,`sessions/${session}/connect`,`sessions/${session}/read`,`sessions/${session}/write`])assert.equal(accessPolicy('POST','/api/managed-rdp/'+path).requiredRole,'Reader');
  assert.equal(accessPolicy('GET',`/api/managed-rdp/sessions/${session}/websocket`).requiredRole,'Reader');
  assert.equal(accessPolicy('POST','/api/managed-rdp/sessions').requiredRole,'Operator');
  for(const [method,path] of [['GET','sessions'],['POST','sessions/not-a-uuid/end'],['POST',`sessions/${session}/websocket`],['DELETE','heartbeat'],['POST','unknown']])assert.equal(accessPolicy(method,'/api/managed-rdp/'+path).requiredRole,'Admin');
});

test('a slow WebSocket startup can finish on the original socket after five seconds',async()=>{
  const f=fixture(),socket=new Socket();await f.binding.start();
  f.options.upgrade=async()=>{f.options.time=6500;};
  assert.equal(await f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate),true);
  assert.equal(socket.destroyed,false);assert.match(socket.bytes[0],/101/);
  socket.destroy();await tick();await f.binding.stop();
});

test('the longer WebSocket setup deadline cannot authorize a late Windows sign-in',async()=>{
  const f=fixture(),socket=new Socket();await f.binding.start();
  f.options.authenticate=async()=>{f.options.time=5000;return {ok:true,user:principal};};
  await assert.rejects(f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate));
  assert.equal(socket.destroyed,true);assert.ok(!f.events.some(event=>event[0]==='upgrade'));
  await f.binding.stop();
});

test('stop denies before socket teardown and cannot complete until pending authentication actually settles',async()=>{
  const f=fixture(),wait=deferred();await f.binding.start();f.options.authenticate=()=>wait.promise;const socket=new Socket();
  const work=f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate),rejected=assert.rejects(work);await tick();
  let done=false;const stop=f.binding.stop();stop.then(()=>{done=true;});assert.equal(f.events.at(-1),'deny');assert.equal(socket.destroyed,true);await tick();assert.equal(done,false);
  wait.resolve({ok:true,user:principal});await rejected;await stop;assert.equal(f.binding.state,'CLOSED');assert.ok(!f.events.some(x=>Array.isArray(x)&&x[0]==='upgrade'));
});

test('unknown socket closure is retained and prevents CLOSED even when destroy returns successfully',async()=>{
  const f=fixture();await f.binding.start();const socket=new Socket();socket.confirmClose=false;await f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate);
  assert.equal(f.binding.retainedSocketCount,1);await assert.rejects(f.binding.stop());assert.equal(f.binding.state,'HOLD');assert.equal(f.binding.retainedSocketCount,1);
  socket.emit('close');await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
});

test('failed cleanup and synchronous stop reentry cannot skip the failed owner stop receipt',async()=>{
  const f=fixture();await f.binding.start();let nested;f.options.stopSync=()=>{nested=f.binding.stop();};f.options.stop=()=>Promise.reject(new Error('UNKNOWN_NATIVE_CLOSE'));
  const stop=f.binding.stop();assert.equal(nested,stop);await assert.rejects(stop);assert.equal(f.binding.state,'HOLD');f.options.stop=null;await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
});

test('late authentication cannot reach an owner after the original upgrade deadline times out',async()=>{
  const f=fixture(),wait=deferred();await f.binding.start();f.options.authenticate=()=>wait.promise;const socket=new Socket();
  const original=setTimeout;globalThis.setTimeout=(fn,ms,...args)=>original(fn,Math.min(ms,20),...args);
  try{
    await assert.rejects(f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate));assert.equal(f.binding.pendingCount,1);assert.equal(socket.destroyed,true);
    wait.resolve({ok:true,user:principal});await tick();assert.equal(f.binding.pendingCount,0);assert.ok(!f.events.some(x=>Array.isArray(x)&&x[0]==='upgrade'));await f.binding.stop();
  }finally{globalThis.setTimeout=original;}
});

test('failed timer clock setup seals queued authentication before it can run',async()=>{
  let reads=0,auth=0;const binding=createGatewayServerBinding({now:()=>++reads===2?NaN:0});await binding.start();const socket=new Socket();
  await assert.rejects(binding.handleUpgrade(request(),socket,Buffer.alloc(0),async()=>{auth++;return {ok:true};}));await tick();assert.equal(auth,0);await binding.stop();
});

test('startup and stop promises are rooted before callbacks and cannot publish late RUNNING',async()=>{
  const f=fixture(),wait=deferred();f.options.start=()=>wait.promise;const start=f.binding.start(),failed=assert.rejects(start);assert.equal(f.binding.start(),start);await tick();const stop=f.binding.stop();
  wait.resolve();await failed;await stop;assert.equal(f.binding.state,'CLOSED');await assert.rejects(f.binding.start());
});


test('a delegated boundary failure after an accepted 101 only closes and never appends a second HTTP response',async()=>{
  const f=fixture();await f.binding.start();f.owner.handleUpgrade=async(req,socket)=>{socket.end('HTTP/1.1 101 Switching Protocols\r\n\r\n');throw new Error('UNKNOWN_ACCEPTED_WRITE');};const socket=new Socket();
  await assert.rejects(f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate));await tick();assert.equal(socket.bytes.length,1);assert.match(socket.bytes[0],/101/);assert.equal(socket.destroyed,true);await f.binding.stop();
});

test('clock reentry into stop immediately before handoff cannot dispatch a new owned upgrade',async()=>{
  const f=fixture();await f.binding.start();let reads=0,stop;
  // The real shared authenticator still observes the proof; the binding's final
  // clock is an adversarial callback capable of initiating shutdown.
  const binding=createGatewayServerBinding({owner:f.owner,now:()=>{if(++reads===4)stop=binding.stop();return 0;}});await binding.start();const socket=new Socket();
  await assert.rejects(binding.handleUpgrade(request(),socket,Buffer.alloc(0),async req=>{req.hyperwatchUser=principal;return {ok:true};}));await stop;
  assert.ok(!f.events.some(x=>Array.isArray(x)&&x[0]==='upgrade'));await f.binding.stop();
});


test('a gateway that needs twelve seconds to stop is confirmed and the limit stays below the service limit',async()=>{
  const f=fixture(),wait=deferred();await f.binding.start();f.options.stop=()=>wait.promise;
  const stop=f.binding.stop();await tick();f.options.time=12000;wait.resolve();await stop;assert.equal(f.binding.state,'CLOSED');
  const host=await readFile(new URL('../services/HyperWatch.ServiceHost.cs',import.meta.url),'utf8');
  assert.ok(gatewayStopMilliseconds<=Number(/CoreStopExitMilliseconds = (\d+);/.exec(host)[1])-5000);
});

test('original stop budget includes synchronous owned denial and every socket teardown callback',async()=>{
  for(const slow of ['owner','socket']){
    const f=fixture();await f.binding.start();
    if(slow==='owner')f.options.stopSync=()=>{f.options.time=gatewayStopMilliseconds+1000;};
    else{const socket=new Socket();await f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate);const close=socket.destroy.bind(socket);socket.destroy=()=>{f.options.time=gatewayStopMilliseconds+1000;close();};}
    await assert.rejects(f.binding.stop());assert.equal(f.binding.state,'HOLD');await tick();f.options.stopSync=null;await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
  }
});

test('timer cleanup and the following publication microtask cannot rebase or escape the original stop deadline',async()=>{
  for(const queued of [false,true]){
    const f=fixture();await f.binding.start();const original=clearTimeout;let used=false;
    globalThis.clearTimeout=timer=>{original(timer);if(!used){used=true;if(queued)queueMicrotask(()=>{f.options.time=gatewayStopMilliseconds;});else f.options.time=gatewayStopMilliseconds;}};
    try{await assert.rejects(f.binding.stop());assert.equal(f.binding.state,'HOLD');}finally{globalThis.clearTimeout=original;}
    await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
  }
});

test('upgrade cannot return success after timer disposal consumes the remaining deadline',async()=>{
  const f=fixture();await f.binding.start();const socket=new Socket(),original=clearTimeout;let used=false;
  globalThis.clearTimeout=timer=>{original(timer);if(!used){used=true;f.options.time=9000;}};
  try{await assert.rejects(f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate));await tick();assert.equal(socket.destroyed,true);assert.equal(socket.bytes.length,1);assert.match(socket.bytes[0],/101/);}
  finally{globalThis.clearTimeout=original;}
  await f.binding.stop();
});

test('an upgrade request beyond the capacity is refused alone and never authenticated',async()=>{
  const f=fixture(),wait=deferred();await f.binding.start();let authentications=0;
  f.options.authenticate=()=>{authentications++;return wait.promise;};
  const upgrade=socket=>f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate);
  const sockets=Array.from({length:64},()=>new Socket()),work=sockets.map(upgrade);await tick();
  assert.equal(authentications,64);assert.equal(f.binding.pendingCount,64);assert.equal(f.binding.retainedSocketCount,64);
  for(let n=0;n<33;n++){
    // The outer server owns a refused socket, also while its closure is unknown.
    const socket=new Socket();socket.confirmClose=false;await assert.rejects(upgrade(socket));assert.equal(socket.destroyed,true);
  }
  assert.equal(authentications,64);assert.equal(f.binding.pendingCount,64);assert.equal(f.binding.retainedSocketCount,64);
  // Any signed-in user can send these requests. Sessions of others must go on.
  assert.equal(f.binding.state,'RUNNING');assert.ok(!f.events.includes('deny'));assert.ok(sockets.every(socket=>!socket.destroyed));
  wait.resolve({ok:true,user:principal});assert.deepEqual(await Promise.all(work),Array(64).fill(true));
  // A slot is free only when its socket has really closed.
  sockets[0].confirmClose=false;sockets[0].destroy();await tick();await assert.rejects(upgrade(new Socket()));
  sockets[0].emit('close');assert.equal(await upgrade(new Socket()),true);
  await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
});

test('shared authentication returns the same immutable principal used by observation and generic policy',async()=>{
  const original={...principal},events=[];const authenticate=createApplicationRequestAuthenticator({authenticator:{async authenticate(){return {ok:true,user:original,freshAuthentication:true};}},
    observeAuthenticated:req=>events.push(req.hyperwatchUser),now:()=>0,audit(){original.role='Admin';},log:{warn(){}}});
  const req=request(),result=await authenticate(req,new URL('http://localhost/api/managed-rdp/sessions'));
  assert.equal(result.user,req.hyperwatchUser);assert.equal(result.user,events[0]);assert.equal(result.user.role,'Operator');assert.equal(original.role,'Admin');assert.ok(Object.isFrozen(result));
});

test('an unchanged sign-in is recorded at intervals, and a new role or a refusal at once',async()=>{
  const recorded=[],minute=60000;let time=0,answer;
  const authenticate=createApplicationRequestAuthenticator({authenticator:{async authenticate(){return answer;}},now:()=>time,
    audit:event=>recorded.push(`${event.eventType} ${event.role||''}`.trim()),log:{warn(){}}});
  const send=()=>authenticate(request('POST','/api/managed-rdp/heartbeat'),new URL('http://localhost/api/managed-rdp/heartbeat'));
  const as=(role,sid=principal.sid)=>({ok:true,user:{...principal,role,sid},freshAuthentication:true});
  const take=()=>recorded.splice(0);
  answer=as('Operator');
  for(time=0;time<15*minute;time+=3000)assert.equal((await send()).ok,true);
  assert.deepEqual(take(),['authentication.succeeded Operator']);
  time=15*minute;await send();assert.deepEqual(take(),['authentication.succeeded Operator']);
  answer=as('Reader');await send();await send();assert.deepEqual(take(),['authentication.succeeded Reader']);
  // Going back to an earlier role is a change too, however short the detour was.
  answer=as('Operator');await send();await send();assert.deepEqual(take(),['authentication.succeeded Operator']);
  answer=as('Reader');await send();assert.deepEqual(take(),['authentication.succeeded Reader']);
  answer=as('Reader','S-1-5-21-1001-2002-3003-1005');await send();assert.deepEqual(take(),['authentication.succeeded Reader']);
  answer=as('Reader');await send();assert.deepEqual(take(),[]);
  answer={ok:false,status:403,username:principal.name};await send();await send();
  assert.deepEqual(take(),['authentication.denied','authentication.denied']);
});

const serverSource=await readFile(new URL('../src/server.mjs',import.meta.url),'utf8');
const callbackStart=serverSource.indexOf('const server = http.createServer('),callbackEnd=serverSource.indexOf('server.requestTimeout',callbackStart);
assert.ok(callbackStart>=0 && callbackEnd>callbackStart);
const makeActualHttp=deps=>new Function('deps',`const {http,authenticateRequest,writeAuthFailure,accessPolicy,roleAtLeast,audit,completeAudit,createPrivilegedActionAudit,json,sameOriginMutation,gateway,api,serveStatic,publicDir,securityHeaders,log,remoteAddress}=deps;${serverSource.slice(callbackStart,callbackEnd)}return server;`)(deps);
test('actual outer HTTP callback closes delegated uncertain output without a second body write',async()=>{
  const writes=[],res=new EventEmitter();Object.assign(res,{headersSent:false,writableEnded:false,writeHead(){this.headersSent=true;},end(value){writes.push(value);throw new Error('PARTIAL_END');},destroy(){this.destroyed=true;}});
  const handler=makeActualHttp({http:{createServer:handler=>handler},authenticateRequest:async()=>({ok:true,user:principal}),accessPolicy,roleAtLeast,audit(){},completeAudit(){return true;},createPrivilegedActionAudit,sameOriginMutation:()=>true,
    gateway:{async handleHttp(req,res){res.writeHead(200);res.end('private-result');}},json(){throw new Error('No second JSON response is allowed');},log:{error(){}},remoteAddress:()=>''});
  await handler(request('POST','/api/managed-rdp/sessions'),res);assert.deepEqual(writes,['private-result']);assert.equal(res.destroyed,true);
});

test('actual global shutdown cannot report success until both binding cleanup and outer HTTP server closure are confirmed',async()=>{
  const begin=serverSource.indexOf('let shutdownWork=null;'),end=serverSource.indexOf("process.on('SIGTERM'",begin);assert.ok(begin>=0 && end>begin);
  const ownerClose=deferred(),exit=[];let closeCallback,reentered,shutdown;
  const gateway={stop(){reentered=shutdown(0);return ownerClose.promise;}},server={close(done){closeCallback=done;}},process={exit:code=>exit.push(code)};
  shutdown=new Function('gateway','server','process','log',`let managedStartupRetryTimer=null;${serverSource.slice(begin,end)}return shutdown;`)(gateway,server,process,{error(){}});
  const work=shutdown(0);assert.equal(reentered,work);ownerClose.resolve();await tick();assert.deepEqual(exit,[]);closeCallback();await work;assert.deepEqual(exit,[0]);
});


test('repeated bounded stop timeouts retain a single underlying drain without replay or growing pending roots',async()=>{
  const f=fixture(),wait=deferred();await f.binding.start();f.options.authenticate=()=>wait.promise;const socket=new Socket();
  const work=f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate),failed=assert.rejects(work);await tick();
  const original=setTimeout;globalThis.setTimeout=(fn,ms,...args)=>original(fn,Math.min(ms,20),...args);
  try{
    for(let n=0;n<3;n++){await assert.rejects(f.binding.stop());assert.equal(f.binding.state,'HOLD');assert.equal(f.binding.pendingCount,2);}
    assert.equal(f.events.filter(x=>x==='deny').length,1);
    wait.resolve({ok:true,user:principal});await failed;await tick();assert.equal(f.binding.pendingCount,0);await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
  }finally{globalThis.setTimeout=original;}
});

test('an observer failure latches actual owned forwarding denial before surfacing an authentication error',async()=>{
  const f=fixture();await f.binding.start();f.owner.observeAuthenticated=()=>{throw new Error('UNKNOWN_AUTHORITY');};
  assert.throws(()=>f.binding.observeAuthenticated(request()));assert.equal(f.binding.state,'HOLD');assert.equal(f.events.at(-1),'deny');await f.binding.stop();
});


test('upgrade caller final fence rejects a deadline consumed between timer cleanup and public promise publication',async()=>{
  const f=fixture();await f.binding.start();const socket=new Socket(),original=clearTimeout;let used=false;
  globalThis.clearTimeout=timer=>{original(timer);if(!used){used=true;queueMicrotask(()=>{f.options.time=9000;});}};
  try{await assert.rejects(f.binding.handleUpgrade(request(),socket,Buffer.alloc(0),f.authenticate));await tick();assert.equal(socket.destroyed,true);assert.equal(socket.bytes.length,1);}
  finally{globalThis.clearTimeout=original;}
  await f.binding.stop();
});

test('raw close ownership precedes the first fallible clock and consumes a single synchronous close event',async()=>{
  let first=true,binding,stop;const socket=new Socket();socket.destroy=function(){if(!this.destroyed){this.destroyed=true;this.emit('close');}};
  binding=createGatewayServerBinding({now:()=>{if(first){first=false;stop=binding.stop();}return 0;}});await binding.start();
  await assert.rejects(binding.handleUpgrade(request(),socket,Buffer.alloc(0),async()=>{throw new Error('Authentication must not run');}));await stop;
  assert.equal(binding.retainedSocketCount,0);assert.equal(binding.pendingCount,0);assert.equal(binding.state,'CLOSED');
});

test('actual binding Core owner tunnel and browser leg share the accepted upgrade deadline through upstream and 101 fences',async()=>{
  for(const phase of ['connect','accept','valid']){
    let time=0,leg;const effects=[];const now=()=>time;
    const bridge={state:'NEW',assertLive(){if(this.state==='HOLD')throw new Error('DENIED');},assertFresh(){},clock:now,pausedMilliseconds:()=>0,deny(){this.state='HOLD';},
      async connectWebSocket(context,browser,remaining,fence){leg=browser;assert.ok(remaining<=5000);if(phase==='connect')time=9100;fence();effects.push('upstream');this.state='WEBSOCKET';},
      async authorizeWebSocket(){time=Math.max(time,phase==='accept'?9100:6500);},async sendWebSocket(){}};
    const registry={async authorize(){},async recoverAndClose(){bridge.deny();}};
    const owner=createGatewayCoreOwner({build:{sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),manifestSha256:'c'.repeat(64)},approvedOrigin:'https://hyperwatch.test',now,
      nativeFactory:()=>({async open(){},async start(){},async recoverAndClose(){}}),recoveryFactory:()=>({pendingCount:0,async describe(){return null;},async reconcile(){return {owner:null,result:{closed:true}};}}),
      currentFactory:()=>({observe(){},close(){},readCurrent(){}}),registryFactory:()=>registry,httpFactory:()=>async()=>false,
      tunnelFactory:options=>createGatewayTunnelBoundary({...options,createBridge:()=>bridge})});
    const binding=createGatewayServerBinding({owner,now});await binding.start();
    const authenticate=createApplicationRequestAuthenticator({authenticator:{async authenticate(){time=4000;return {ok:true,user:principal};}},observeAuthenticated:req=>binding.observeAuthenticated(req),now,audit(){},log:{warn(){}}});
    class WireSocket extends Duplex{constructor(){super();this.bytes=Buffer.alloc(0);}_read(){}_write(data,encoding,done){this.bytes=Buffer.concat([this.bytes,data]);done();}setTimeout(){return this;}setNoDelay(){return this;}}
    const socket=new WireSocket(),req={...request(),rawHeaders:['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=SYNTHETIC','Upgrade','websocket','Connection','Upgrade','Sec-WebSocket-Key',Buffer.alloc(16).toString('base64'),'Sec-WebSocket-Version','13','Sec-WebSocket-Protocol','guacamole']};
    const opening=binding.handleUpgrade(req,socket,Buffer.alloc(0),request=>authenticate(request,new URL('http://localhost'+request.url)));
    if(phase==='valid'){
      assert.equal(await opening,true);assert.ok(socket.bytes.includes(Buffer.from('101 Switching Protocols')));
      const before=socket.bytes.length;time=10000;await leg.send('3.nop;',()=>{});assert.ok(socket.bytes.length>before,'ongoing frames require their fresh operation budget, not the expired initial handshake');await leg.close();
    }else{
      await assert.rejects(opening);assert.equal(socket.bytes.includes(Buffer.from('101 Switching Protocols')),false);
      assert.deepEqual(effects,phase==='connect'?[]:['upstream']);
    }
    await tick();await binding.stop();assert.equal(binding.state,'CLOSED');
  }
});


test('actual persistent signal registrations share one pending shutdown across repeated SIGTERM and SIGINT events',async()=>{
  const begin=serverSource.indexOf('let shutdownWork=null;'),end=serverSource.indexOf("process.on('uncaughtException'",begin);assert.ok(begin>=0 && end>begin);
  const process=new EventEmitter(),ownerClose=deferred(),exits=[];let ownerCalls=0,serverCalls=0,closeCallback;
  process.exit=code=>exits.push(code);
  const shutdown=new Function('gateway','server','process','log',`let managedStartupRetryTimer=null;${serverSource.slice(begin,end)}return shutdown;`)(
    {stop(){ownerCalls++;return ownerClose.promise;}},{close(done){serverCalls++;closeCallback=done;}},process,{error(){}});
  for(const signal of ['SIGTERM','SIGTERM','SIGINT','SIGINT','SIGTERM']){process.emit(signal);assert.equal(process.listenerCount(signal),1);}
  assert.equal(ownerCalls,1);assert.equal(serverCalls,1);assert.deepEqual(exits,[]);const held=shutdown(0);assert.equal(shutdown(0),held);
  ownerClose.resolve();await tick();assert.deepEqual(exits,[]);closeCallback();await held;assert.deepEqual(exits,[0]);
  process.emit('SIGTERM');await tick();assert.equal(ownerCalls,1);assert.deepEqual(exits,[0]);
});

test('completed maintenance never admits managed HTTP, upgrade or authentication observation',async()=>{
  const f=fixture();f.options.start=()=>{f.owner.state='REMOVED';};await f.binding.start();assert.equal(f.binding.state,'MAINTENANCE');
  const req=request(),res=response();f.binding.observeAuthenticated(req);assert.equal(await f.binding.handleHttp(req,res),true);assert.equal(res.status,503);
  const socket=new Socket();await assert.rejects(f.binding.handleUpgrade(req,socket,Buffer.alloc(0),f.authenticate));assert.equal(socket.destroyed,true);
  assert.ok(!f.events.some(entry=>Array.isArray(entry) && ['observe','http','upgrade'].includes(entry[0])));await f.binding.stop();assert.equal(f.binding.state,'CLOSED');
});
test('HW-41 a held gateway session registry is recovered by a Core restart, never reopened in-process',async()=>{
  // Injected owners are never installed authority, so they never ask for recovery.
  const owner={state:'RUNNING',sessionState:'HOLD',async start(){},async stop(){},observeAuthenticated(){},handleHttp(){},handleUpgrade(){}};
  const binding=createGatewayServerBinding({owner});await binding.start();
  assert.equal(binding.recoveryRequired,false);assert.equal(binding.installedRuntimeAvailable,false);await binding.stop();
  const ownerSource=await readFile(new URL('../src/gateway-core-owner.mjs',import.meta.url),'utf8');
  assert.match(ownerSource,/get sessionState\(\)\{return registry\?\.state\?\?null;\}/);
  const bindingSource=await readFile(new URL('../src/gateway-server-binding.mjs',import.meta.url),'utf8');
  assert.match(bindingSource,/get recoveryRequired\(\)\{return installed && reachedRunning && \(state==='HOLD' \|\| owner\?\.state==='HOLD' \|\| owner\?\.sessionState==='HOLD'\);\}/);
  assert.match(bindingSource,/owner\?\.sessionState!=='HOLD'/);
  const server=await readFile(new URL('../src/server.mjs',import.meta.url),'utf8');
  assert.match(server,/gateway\.recoveryRequired===true/);
  assert.match(server,/shutdown\(gatewayRecoveryExitCode\)\.catch\(\(\)=>\{\}\)\.finally\(\(\)=>process\.exit\(gatewayRecoveryExitCode\)\)/);
  const services=await readFile(new URL('../scripts/Manage-HyperWatchServices.ps1',import.meta.url),'utf8');
  assert.match(services,/foreach\(\$recoverable in @\('HyperWatchCore','HyperWatchCollector'\)\)\{\s*\$null=Invoke-HyperWatchSc -Arguments @\('failure',\$recoverable,'reset=','3600','actions=','restart\/10000\/restart\/30000\/restart\/120000'\)/);
  const installer=await readFile(new URL('../scripts/Install-HyperWatch.ps1',import.meta.url),'utf8');
  assert.match(installer,/if\(\$UseServiceRuntime -and \$Repair\)\{[\s\S]{0,260}foreach\(\$recoverable in @\('HyperWatchCore','HyperWatchCollector'\)\)\{\s*\$null=& \$scExe failure \$recoverable reset= 3600 actions= restart\/10000\/restart\/30000\/restart\/120000/);
});
