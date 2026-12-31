// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {EventEmitter} from 'node:events';
import {createGatewayHttpBoundary} from '../src/gateway-http-boundary.mjs';
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
const id='33333333-3333-4333-8333-333333333333';
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
function fixture(){
  const calls=[],options={};let clock=0;
  const registry={
    createBrowser(context){calls.push(['browser',context]);return {setCookie:'__Host-HyperWatchGateway=SYNTHETIC; Path=/; Secure; HttpOnly; SameSite=Strict'};},
    heartbeat(context,value){calls.push(['heartbeat',context,value]);return [{id,paused:false}];},
    async launch(context,value){calls.push(['launch',context,value]);if(options.launch)await options.launch();return {id,clusterId:value.clusterId,vmId:value.vmId,state:'ACTIVE'};},
    async describe(context,value,remaining){calls.push(['view',context,value,remaining]);if(options.metadata)return options.metadata();return {id,renewAfterMilliseconds:14000};},
    async renew(context,value,remaining){calls.push(['renew',context,value,remaining]);if(options.metadata)return options.metadata();return {renewAfterMilliseconds:15000};},
    async end(context,value){calls.push(['end',context,value]);if(options.end)await options.end();},
    async signOff(context){calls.push(['signoff',context]);},
  };
  const boundary=createGatewayHttpBoundary(registry,{now:()=>clock});
  function request(path='heartbeat',value=path==='heartbeat'?{session:id}:{},change={}){
    const req=new PassThrough({autoDestroy:false});Object.assign(req,{method:'POST',url:'/api/managed-rdp/'+path,hyperwatchUser:principal,hyperwatchAuthenticatedAt:clock,
      rawHeaders:['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=SYNTHETIC','Content-Type','application/json'],complete:false},change);
    const res=new EventEmitter();Object.assign(res,{headersSent:false,destroyed:false,writableFinished:false,
      writeHead(status,headers){if(options.writeFail)throw new Error('PRIVATE_WRITE');res.status=status;res.headers=headers;res.headersSent=true;options.afterHeaders?.();},
      end(data){res.data=data;if(!options.unflushed){res.writableFinished=true;res.emit('finish');}},
      destroy(){res.destroyed=true;res.emit('close');},
    });
    const pending=boundary(req,res);if(!options.stallBody)queueMicrotask(()=>{req.complete=true;req.end(Buffer.isBuffer(value)?value:JSON.stringify(value));});
    return {req,res,pending};
  }
  return {request,calls,options,boundary,advance:value=>{clock=value;}};
}
test('boundary is inert unrelated routes remain unhandled and new sessions use authenticated Core identity only',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);assert.equal(await f.boundary({url:'/api/status'},{}),false);
  const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});assert.equal(await x.pending,true);assert.equal(x.res.status,200);
  assert.deepEqual(f.calls[0][1].principal,principal);assert.ok(Object.isFrozen(f.calls[0][1].principal));assert.equal(f.calls[0][1].origin,'https://hyperwatch.test');
  assert.deepEqual(f.calls[0][2],{clusterId:'cluster',vmId:'vm'});assert.deepEqual(JSON.parse(x.res.data),{id,clusterId:'cluster',vmId:'vm',state:'ACTIVE'});
  assert.equal(x.res.headers['cache-control'],'no-store');assert.equal(x.res.headers['referrer-policy'],'no-referrer');
});
test('browser cookie heartbeat end and signoff use fixed POST routes and finite replies',async()=>{
  const f=fixture();
  for(const [path,method] of [['browser','browser'],['heartbeat','heartbeat'],[`sessions/${id}/end`,'end'],['signoff','signoff']]){
    const x=f.request(path);await x.pending;assert.equal(x.res.status,200);assert.equal(f.calls.at(-1)[0],method);
    if(path==='heartbeat'){assert.deepEqual(JSON.parse(x.res.data),{refreshed:true,sessions:[{id,paused:false}]});assert.equal(f.calls.at(-1)[2],id);}
    if(path==='browser')assert.match(x.res.headers['set-cookie'],/Secure; HttpOnly; SameSite=Strict/);
    if(path==='signoff')assert.match(x.res.headers['set-cookie'],/Max-Age=0/);
  }
});
test('raw duplicate missing and ambiguous boundary headers reject before registry effects',async()=>{
  const headers=['Origin','https://hyperwatch.test','Cookie','__Host-HyperWatchGateway=SYNTHETIC','Content-Type','application/json'];
  for(const rawHeaders of [headers.concat(['oRiGiN','https://evil.test']),headers.concat(['COOKIE','foreign']),headers.concat(['Content-Type','application/json']),
    headers.concat(['Transfer-Encoding','chunked']),headers.slice(2),headers.slice(0,4),headers.concat(['odd']),headers.concat(['Content-Length',{}])]){
    const f=fixture(),x=f.request('heartbeat',{session:id}, {rawHeaders});await x.pending;assert.equal(x.res.status,403);assert.equal(f.calls.length,0);
  }
});
test('encoded paths queries wrong methods content types and identity-bearing heartbeat bodies are rejected',async()=>{
  for(const change of [{method:'GET'},{url:'/api/managed-rdp/heartbeat?sid=x'},{url:'/api/managed-rdp/%68eartbeat'},
    {url:'/api/managed-rdp/sessions/../heartbeat'},{url:'/api/managed-rdp/signoff#x'},{rawHeaders:['Origin','https://hyperwatch.test','Cookie','x','Content-Type','text/plain']}]){
    const f=fixture(),x=f.request('heartbeat',{session:id},change);await x.pending;assert.equal(x.res.status,403);assert.equal(f.calls.length,0);
  }
  for(const path of ['heartbeat','browser','signoff',`sessions/${id}/end`]){
    const f=fixture(),x=f.request(path,{sid:principal.sid,role:'Admin'});await x.pending;assert.equal(x.res.status,403);assert.equal(f.calls.length,0);
  }
});
test('a heartbeat names exactly the one session of its window',async()=>{
  for(const value of [{},{session:''},{session:'x'},{session:id.toUpperCase().replace('3','A')},{session:[id]},{session:null},{session:id,role:'Admin'},{sessions:[id]},{session:id+'\n'}]){
    const f=fixture(),x=f.request('heartbeat',value);await x.pending;assert.equal(x.res.status,403,JSON.stringify(value));assert.equal(f.calls.length,0);
  }
});
test('JSON is strictly bounded decoded and object-only; declared length must match exact bytes',async()=>{
  for(const value of [null,[],1,'text',Buffer.from([0xff]),Buffer.from('{'),{padding:'x'.repeat(2048)}]){
    const f=fixture(),x=f.request('heartbeat',value);await x.pending;assert.equal(x.res.status,403);assert.equal(f.calls.length,0);
    x.req.emit('error',new Error('late stream failure'));x.req.emit('close');
  }
  for(const length of ['1','0002','99999','-1']){
    const f=fixture(),x=f.request('heartbeat',{session:id}, {rawHeaders:['Origin','https://hyperwatch.test','Cookie','x','Content-Type','application/json','Content-Length',length]});
    await x.pending;assert.equal(x.res.status,403);assert.equal(f.calls.length,0);
  }
});
test('response disconnect during pending launch closes the exact late accepted session without success publication',async()=>{
  const f=fixture(),entered=deferred(),wait=deferred();f.options.launch=async()=>{entered.resolve();await wait.promise;};
  const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});await entered.promise;x.res.destroy();wait.resolve();await x.pending;
  assert.ok(f.calls.some(value=>value[0]==='end' && value[2]===id));assert.equal(x.res.data,undefined);
});
test('a lost unflushed successful response still owns disconnect cleanup until actual response finish',async()=>{
  const f=fixture();f.options.unflushed=true;const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});await x.pending;
  assert.equal(x.res.status,200);assert.equal(x.res.listenerCount('error'),1);x.res.destroy();
  await new Promise(resolve=>setImmediate(resolve));assert.equal(f.calls.at(-1)[0],'end');assert.equal(f.calls.at(-1)[2],id);
  assert.equal(f.calls.filter(value=>value[0]==='end').length,1);
});
test('response serialization or write failure cleans the exact accepted session and exposes no private error',async()=>{
  const f=fixture();f.options.writeFail=true;const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});
  await x.pending;assert.equal(f.calls.at(-1)[0],'end');assert.equal(x.res.destroyed,true);assert.equal(x.res.data,undefined);
});
test('body timeout aborted stream and backwards or expired parsing clocks deny before session effects',{timeout:5000},async()=>{
  const f=fixture();f.options.stallBody=true;const x=f.request();await x.pending;assert.equal(x.res.status,503);assert.equal(f.calls.length,0);
  for(const clock of [-1,2000,NaN]){
    const g=fixture();g.options.stallBody=true;const request=g.request();g.advance(clock);request.req.complete=true;request.req.end('{}');
    await request.pending;assert.equal(request.res.status,clock===2000?503:403);assert.equal(g.calls.length,0);
  }
  const g=fixture();g.options.stallBody=true;const request=g.request();request.req.emit('aborted');await request.pending;
  assert.equal(request.res.status,403);assert.equal(g.calls.length,0);request.req.emit('error',new Error('late aborted'));request.req.emit('close');
});
test('asynchronous response errors before pending launch or before flush are owned and close the late session exactly once',async()=>{
  for(const phase of ['pending','unflushed']){
    const f=fixture(),entered=deferred(),wait=deferred();
    if(phase==='pending')f.options.launch=async()=>{entered.resolve();await wait.promise;};else f.options.unflushed=true;
    const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});
    if(phase==='pending')await entered.promise;else await x.pending;
    assert.doesNotThrow(()=>x.res.emit('error',new Error('PRIVATE_RESPONSE_ERROR')));
    wait.resolve();await x.pending;await new Promise(resolve=>setImmediate(resolve));
    assert.equal(x.res.destroyed,true);assert.equal(f.calls.filter(value=>value[0]==='end').length,1);
  }
});
test('failed response cleanup is never automatically retried by disconnect catch or destroy',async()=>{
  for(const phase of ['disconnect','write']){
    const f=fixture(),entered=deferred(),wait=deferred();f.options.end=async()=>{throw new Error('PRIVATE_CLEANUP_FAILURE');};
    if(phase==='disconnect')f.options.launch=async()=>{entered.resolve();await wait.promise;};else f.options.writeFail=true;
    const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});
    if(phase==='disconnect'){await entered.promise;x.res.destroy();wait.resolve();}
    await x.pending;await new Promise(resolve=>setImmediate(resolve));assert.equal(f.calls.filter(value=>value[0]==='end').length,1);
  }
});
test('a launch the server is too busy for is answered with 429, and every other refusal with the same fixed 403',async()=>{
  for(const [error,status,text] of [[Object.assign(new Error('PRIVATE_BUSY'),{code:'GW_GATEWAY_BUSY'}),429,'The server is too busy for another managed remote session.'],
    [Object.assign(new Error('PRIVATE'),{code:'GW_SESSION_REJECTED'}),403,'Managed remote session request rejected.'],[null,403,'Managed remote session request rejected.']]){
    const f=fixture();f.options.launch=async()=>{throw error;};const x=f.request('sessions',{clusterId:'cluster',vmId:'vm'});await x.pending;
    assert.equal(x.res.status,status);assert.deepEqual(JSON.parse(x.res.data),{error:text});assert.equal(x.res.headers['set-cookie'],undefined);
    assert.equal(f.calls.some(value=>value[0]==='end'),false);
    // The audit entry of a refused launch names the VM.
    assert.deepEqual(x.req.hyperwatchAuditDetails,{clusterId:'cluster',vmId:'vm'});
  }
  for(const value of [{},{clusterId:'cluster'},{clusterId:'cluster',vmId:'v\nm'},{clusterId:'cluster',vmId:'v'.repeat(257)},{clusterId:'cluster',vmId:{}}]){
    const f=fixture();f.options.launch=async()=>{throw new Error('PRIVATE');};const x=f.request('sessions',value);await x.pending;assert.equal(x.res.status,403);assert.equal(x.req.hyperwatchAuditDetails,undefined);
  }
});
test('only Core authentication metadata supplies proof time; missing future or malformed timestamps cannot reach the registry',async()=>{
  for(const hyperwatchAuthenticatedAt of [undefined,null,'0',NaN,Infinity,-1,1]){
    const f=fixture(),x=f.request('browser',{}, {hyperwatchAuthenticatedAt});await x.pending;assert.equal(x.res.status,403);assert.equal(f.calls.length,0);
  }
  const f=fixture();f.advance(9000);const x=f.request('heartbeat',{session:id}, {hyperwatchAuthenticatedAt:8000});await x.pending;
  assert.equal(f.calls[0][1].authenticatedAt,8000);assert.equal(x.res.status,200);
});


test('view and renewal accept only fixed empty routes and pass the original budget after body parsing',async()=>{
  for(const [operation,method] of [['view','view'],['renew','renew']]){
    const f=fixture();f.options.stallBody=true;const x=f.request(`sessions/${id}/${operation}`);f.advance(1900);x.req.complete=true;x.req.end('{}');await x.pending;
    assert.equal(x.res.status,200);assert.equal(f.calls[0][0],method);assert.equal(f.calls[0][2],id);assert.equal(f.calls[0][3],6100);
    const g=fixture(),bad=g.request(`sessions/${id}/${operation}`,{target:'untrusted'});await bad.pending;assert.equal(bad.res.status,403);assert.equal(g.calls.length,0);
  }
});

test('authenticated principal is captured before the body await and cannot be changed by later request mutation',async()=>{
  const f=fixture(),owned={...principal};f.options.stallBody=true;const x=f.request('sessions',{},{hyperwatchUser:owned});
  owned.sid='S-1-5-21-9999';owned.role='Admin';x.req.hyperwatchUser={...owned};x.req.complete=true;x.req.end('{"clusterId":"cluster","vmId":"vm"}');await x.pending;
  assert.deepEqual(f.calls[0][1].principal,principal);assert.ok(Object.isFrozen(f.calls[0][1].principal));
});


test('a request that only came through too slowly is answered as busy, not as refused',async()=>{
  for(const [path,value,status] of [['heartbeat',{session:id},503],[`sessions/${id}/renew`,{},503],[`sessions/${id}/view`,{},503],['sessions',{clusterId:'cluster',vmId:'vm'},429]]){
    // Ten seconds since Windows signed the request in, before or while its body arrives.
    for(const [at,read] of [[10000,10000],[8500,10000]]){
      const f=fixture();f.options.stallBody=true;f.advance(at);const x=f.request(path,value,{hyperwatchAuthenticatedAt:0});f.advance(read);
      x.req.complete=true;x.req.end(JSON.stringify(value));await x.pending;assert.equal(x.res.status,status);assert.equal(f.calls.length,0);
    }
  }
});
test('metadata serialization and header callbacks cannot publish an expired or regressed control response',async()=>{
  for(const operation of ['view','renew'])for(const stage of ['serialize','headers'])for(const clock of [8000,-1,NaN]){
    const f=fixture();if(stage==='serialize')f.options.metadata=()=>({get renewAfterMilliseconds(){f.advance(clock);return 15000;}});
    else f.options.afterHeaders=()=>f.advance(clock);
    const x=f.request(`sessions/${id}/${operation}`);await x.pending;
    if(stage==='serialize'){
      assert.equal(x.res.status,clock===8000?503:403);
      assert.deepEqual(JSON.parse(x.res.data),{error:clock===8000?'The server is too busy to answer in time.':'Managed remote session request rejected.'});
    }
    else{assert.equal(x.res.data,undefined);assert.equal(x.res.destroyed,true);}
  }
});
