// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createGatewayNativeClient as actualGatewayNativeClient} from '../src/gateway-native-client.mjs';
import {fakeGatewayOwnerOptions} from './fixtures/gateway-owner-options.mjs';
const createGatewayNativeClient=(build,options)=>{
  if(!options?.call)return actualGatewayNativeClient(build,options);
  const fixture=fakeGatewayOwnerOptions(build,options.call);
  return actualGatewayNativeClient(build,{...options,call:fixture.call,lifetime:fixture.lifetime});
};
import {createGatewaySessionRegistry} from '../src/gateway-session-registry.mjs';
import {log} from '../src/log.mjs';

const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
const origin='https://hyperwatch.test';
const selection={clusterId:'cluster',vmId:'vm'};
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
const settle=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(actualNative=false){
  let clock=0,tick;const effects=[],options={gatewayAt:-Infinity},history=[];
  const value={principal:{...principal},selection:{...selection,clusterName:'Cluster',vmName:'VM'},
    policy:{enabled:true,provider:'guacamole',baseUrl:'',allowOperator:true,tokenTtlSeconds:30,gatewayMode:'local-wsl',
      redirection:{clipboardCopy:false,clipboardPaste:false,printing:false,drive:false,audio:false,microphone:false}},
    eligible:true,vmState:'running',inventoryIdentity:'actual-source',target:'10.20.30.40',certificate:'sha256:'+'ab:'.repeat(31)+'ab'};
  const grants=new WeakMap(),timings=new WeakMap();
  const fakeClient={state:'RUNNING',
    async issue(plan,authorize,remaining){effects.push(['issue',plan,remaining]);const started=clock;await authorize();if(options.issue)await options.issue();const handle=Object.freeze({});grants.set(handle,authorize);timings.set(handle,{started,ttl:plan.ttl});options.gatewayAt=clock;return handle;},
    // The access of one session, and one answer of the helper for all of them.
    async validate(handle){effects.push(['validate',handle]);await grants.get(handle)();if(options.validate)await options.validate(handle);},
    async renewCoordinated(handle,remaining){effects.push(['renew',handle,remaining]);await grants.get(handle)();if(options.renew)await options.renew();timings.get(handle).started=options.gatewayAt=clock;},
    renewalDelayMilliseconds(handle){const timing=timings.get(handle);return Math.max(0,timing.started+timing.ttl*500-clock);},
    renewalRetryable(){return options.retryable===true;},
    renewalOverdue(handle){return options.overdue===handle;},
    async checkGateway(){effects.push(['gateway']);if(options.gateway)await options.gateway();options.gatewayAt=clock;},
    gatewayCheckAge(){return clock-options.gatewayAt;},
    async end(handle){effects.push(['end',handle]);if(options.end)await options.end();},
    async stop(){effects.push(['stop']);if(options.stop)await options.stop();},
    async recoverAndClose(){effects.push(['recover']);if(options.recover)await options.recover();client.state='CLOSED';},
    createWebSocket(handle,callbacks){effects.push(['websocket',handle,callbacks]);return {callbacks};},
  };
  let issueNumber=0,posts=0;
  const client=actualNative?createGatewayNativeClient({sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),manifestSha256:'c'.repeat(64)},{now:()=>clock,
    call:async(service,operation)=>{
      if(operation==='GatewayTransportIssue')return {ok:true,result:{grantId:'33333333-3333-4333-8333-'+(++issueNumber).toString(16).padStart(12,'0'),installationId:'44444444-4444-4444-8444-444444444444',
        sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),bundleSha256:'c'.repeat(64),workerSession:'d'.repeat(64),keyGeneration:'55555555-5555-4555-8555-555555555555',webCertificateSha256:'e'.repeat(64),webAdmission:'f'.repeat(64),encryptedToken:Buffer.alloc(48,3).toString('base64')}};
      return {ok:true,result:{[operation==='GatewayTransportValidate'?'validated':operation==='GatewayRuntimeRecover'?'closed':'retained']:true}};
    },transport:(receipt,settings)=>({async issue(){await settings.authorize(5000);posts++;return {authToken:'PRIVATE'};},async revoke(){await settings.authorizeCleanup(5000);},recoverManagedCleanup(){}}),
  }):fakeClient;
  const registry=createGatewaySessionRegistry({nativeClient:client,approvedOrigin:origin,now:()=>clock,
    readCurrent:async()=>{if(options.read)await options.read();return value;},schedule:callback=>{tick=callback;return 1;},cancel:()=>effects.push(['cancel']),
    recordSession:event=>{history.push(event);if(options.record)options.record();}});
  const request={principal:{...principal},origin,cookie:'',get authenticatedAt(){return clock;}};
  const create=()=>{const response=registry.createBrowser(request);return {...request,cookie:response.setCookie.split(';',1)[0],get authenticatedAt(){return clock;}};};
  // The window of every open session of this browser reports for itself.
  const beat=req=>{
    const nobody='00000000-0000-4000-8000-000000000000';
    for(const {id} of registry.heartbeat(req,nobody))registry.heartbeat(req,id);
    return registry.heartbeat(req,nobody);
  };
  return {registry,client,request,create,beat,effects,history,value,options,get posts(){return posts;},advance:value=>{clock=value;},tick:()=>tick()};
}

test('private registry is inert until explicit requests and exposes only an opaque browser cookie and session metadata',async()=>{
  const f=fixture();assert.equal(f.effects.length,0);const req=f.create();
  assert.match(req.cookie,/^__Host-HyperWatchGateway=[A-Za-z0-9_-]{43}$/);
  const response=f.registry.createBrowser(f.request);assert.match(response.setCookie,/; Path=\/; Secure; HttpOnly; SameSite=Strict$/);
  const session=await f.registry.launch(req,selection);assert.deepEqual(Object.keys(session),['id','clusterId','vmId','state']);
  assert.ok(Object.isFrozen(session));assert.equal(f.registry.retainedSessionCount,1);assert.equal(f.effects[0][0],'issue');
  await f.registry.authorize(req,session.id);await f.registry.end(req,session.id);assert.equal(f.registry.retainedSessionCount,0);
  assert.deepEqual(f.effects.map(value=>value[0]),['issue','validate','end']);
});
test('untrusted principals foreign origins invalid selections and duplicate cookies cannot issue a grant',async()=>{
  for(const change of [{sid:null},{sid:'administrator'},{authType:'development'},{role:'Reader'}]){
    const f=fixture();assert.throws(()=>f.registry.createBrowser({...f.request,principal:{...principal,...change}}));assert.equal(f.effects.length,0);
  }
  const f=fixture(),req=f.create();
  for(const request of [{...req,origin:'https://evil.test'}, {...req,origin:[origin,origin]}, {...req,cookie:[req.cookie]},
    {...req,cookie:req.cookie+'; '+req.cookie}, {...req,cookie:req.cookie+'='}, {...req,cookie:req.cookie.replace('Gateway=','Gateway="')},
    {...req,principal:{...principal,sid:'S-1-5-21-1001-2002-3003-1005'}}])await assert.rejects(f.registry.launch(request,selection));
  for(const value of [{...selection,target:'10.2.3.4'}, {}, {...selection,vmId:'x\n'}])await assert.rejects(f.registry.launch(req,value));
  assert.equal(f.effects.length,0);assert.equal(f.registry.retainedSessionCount,0);
});
test('sessions bind exact browser nonce and SID even for the same logged-in account',async()=>{
  const f=fixture(),a=f.create(),b=f.create(),session=await f.registry.launch(a,selection);
  await assert.rejects(f.registry.authorize(b,session.id));
  await assert.rejects(f.registry.authorize({...a,principal:{...principal,sid:'S-1-5-21-1001-2002-3003-1005'}},session.id));
  await f.registry.authorize(a,session.id);assert.equal(f.effects.filter(value=>value[0]==='validate').length,1);
});
test('idle timer revokes after thirty silent seconds without any frame and closes both owned legs before native cleanup',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),order=[];
  const ownership=f.registry.ownTunnel(req,session.id,{deny(){order.push('deny');},async close(){order.push('close');}});
  f.options.end=async()=>order.push('end');f.advance(29999);f.tick();assert.deepEqual(order,[]);f.advance(30000);f.tick();assert.deepEqual(order,['deny']);
  assert.throws(ownership.assertLive);await settle();assert.deepEqual(order,['deny','close','end']);
  assert.equal(f.registry.retainedSessionCount,0);assert.equal(f.registry.retainedBrowserCount,0);
  assert.throws(()=>f.beat(req));
});
test('heartbeats require current exact SID and cannot revive an expired proof or extend the original eight-hour maximum',async()=>{
  const f=fixture(),req=f.create();await f.registry.launch(req,selection);
  const maximum=8*60*60*1000;
  for(let current=9000;current<maximum;current+=9000){f.advance(current);f.beat(req);}
  f.advance(maximum);assert.throws(()=>f.beat(req));await settle();assert.equal(f.registry.retainedSessionCount,0);
  const other=fixture(),r=other.create();other.advance(30000);assert.throws(()=>other.beat(r));
});
test('the session history names who opened which VM, and gets one end however the session ends',async()=>{
  const names={actor:principal.name,role:principal.role,...selection,clusterName:'Cluster',vmName:'VM',target:'10.20.30.40'};
  for(const close of [async(f,req,id)=>f.registry.end(req,id),async(f,req)=>f.registry.signOff(req),async f=>{f.advance(30000);f.tick();},
    async(f,req,id)=>{f.value.policy.enabled=false;await assert.rejects(f.registry.authorize(req,id));},async f=>f.registry.recoverAndClose()]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);
    assert.deepEqual(f.history,[{event:'started',id:session.id,...names}]);
    await close(f,req,session.id);await settle();await settle();
    assert.deepEqual(f.history.slice(1),[{event:'ended',id:session.id,...names}]);
  }
  const failed=fixture(),req=failed.create();failed.options.issue=async()=>{throw Error('PRIVATE');};
  await assert.rejects(failed.registry.launch(req,selection));await settle();
  assert.deepEqual(failed.history.map(value=>[value.event,value.vmName]),[['failed','VM']]);
  // A history that cannot be written must not open, keep or close a session.
  const broken=fixture(),owner=broken.create();broken.options.record=()=>{throw Error('disk full');};
  const session=await broken.registry.launch(owner,selection);await broken.registry.authorize(owner,session.id);
  await broken.registry.end(owner,session.id);assert.equal(broken.registry.retainedSessionCount,0);
});
test('sign-off during pending issuance denies late publication and retains then closes the exact late handle',async()=>{
  const f=fixture(),req=f.create(),wait=deferred(),entered=deferred();f.options.issue=async()=>{entered.resolve();await wait.promise;};
  const launch=f.registry.launch(req,selection);const rejected=assert.rejects(launch,{code:'GW_SESSION_REJECTED'});await entered.promise;
  const signoff=f.registry.signOff(req);assert.equal(f.registry.retainedSessionCount,1);wait.resolve();await rejected;await signoff;
  assert.equal(f.registry.retainedSessionCount,0);assert.deepEqual(f.effects.map(value=>value[0]),['issue','end']);
});
test('a role or inventory change cannot be hidden by heartbeat freshness',async()=>{
  for(const mutate of [v=>v.principal.role='Admin',v=>v.target='10.20.30.41',v=>v.inventoryIdentity='changed']){
    const f=fixture(),req=f.create(),entered=deferred(),wait=deferred();
    f.options.issue=async()=>{entered.resolve();await wait.promise;};const launch=f.registry.launch(req,selection);await entered.promise;
    wait.resolve();const session=await launch;mutate(f.value);
    f.advance(1000);f.beat(req);
    await assert.rejects(f.registry.authorize(req,session.id));await settle();assert.equal(f.registry.retainedSessionCount,0);
  }
});
test('one shared-worker uncertainty synchronously revokes every session and retains owners until explicit recovery',async()=>{
  const f=fixture(),a=f.create(),b=f.create(),first=await f.registry.launch(a,selection),second=await f.registry.launch(b,selection),denied=[];
  for(const [req,session] of [[a,first],[b,second]])f.registry.ownTunnel(req,session.id,{deny(){denied.push(session.id);},async close(){}});
  f.options.validate=async()=>{f.client.state='HOLD';throw new Error('PRIVATE_IPC');};
  await assert.rejects(f.registry.authorize(a,first.id),error=>error.message==='GW_SESSION_REJECTED');
  assert.equal(f.registry.state,'HOLD');assert.ok(denied.includes(first.id));assert.ok(denied.includes(second.id));
  await settle();assert.equal(f.registry.retainedSessionCount,2);await f.registry.recoverAndClose();
  assert.equal(f.registry.state,'CLOSED');assert.equal(f.registry.retainedSessionCount,0);assert.equal(f.effects.at(-1)[0],'recover');
});
test('failed tunnel cleanup retains its exact owner and capacity for explicit retry before native recovery',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);let closes=0;
  f.registry.ownTunnel(req,session.id,{deny(){},async close(){if(++closes<3)throw new Error('PRIVATE_CLOSE');}});
  await assert.rejects(f.registry.end(req,session.id));assert.equal(f.registry.state,'HOLD');assert.equal(f.registry.retainedSessionCount,1);
  await assert.rejects(f.registry.recoverAndClose());assert.equal(f.effects.filter(value=>value[0]==='recover').length,0);
  await f.registry.recoverAndClose();assert.equal(closes,3);assert.equal(f.registry.retainedSessionCount,0);
});
test('pending native mutations serialize and preserve the original issue deadline across queue wait',async()=>{
  const f=fixture(),req=f.create(),entered=deferred(),wait=deferred();let issues=0;
  f.options.issue=async()=>{if(++issues===1){entered.resolve();await wait.promise;}};
  const first=f.registry.launch(req,selection);await entered.promise;const second=f.registry.launch(req,selection);
  f.advance(2000);wait.resolve();await first;await second;
  assert.equal(f.effects[1][2],6000);assert.equal(f.effects.filter(value=>value[0]==='issue').length,2);
});
test('expired queued launch cannot issue and cannot evict an already active session',async()=>{
  const f=fixture(),req=f.create(),entered=deferred(),wait=deferred();f.options.issue=async()=>{entered.resolve();await wait.promise;};
  const first=f.registry.launch(req,selection),firstRejected=assert.rejects(first);await entered.promise;
  const second=f.registry.launch(req,selection),secondRejected=assert.rejects(second);f.advance(8000);wait.resolve();await firstRejected;await secondRejected;await settle();
  assert.equal(f.effects.filter(value=>value[0]==='issue').length,1);assert.equal(f.registry.retainedSessionCount,0);
});
test('launch retains its original proof deadline when a later heartbeat refreshes the browser',async()=>{
  const f=fixture(),req=f.create();f.advance(3000);
  f.options.issue=async()=>{f.advance(9500);f.beat(req);f.advance(10000);};
  await assert.rejects(f.registry.launch({...req,authenticatedAt:0},selection));await settle();
  assert.deepEqual(f.effects.map(value=>value[0]),['issue','end']);assert.equal(f.effects[0][2],7000);
});
test('opening a window and connecting it do not wait for the helper',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();f.options.gateway=()=>wait.promise;
  f.advance(1000);f.tick();await settle();assert.equal(f.effects.filter(value=>value[0]==='gateway').length,1);
  await f.registry.authorize(req,session.id);assert.equal((await f.registry.describe(req,session.id)).id,session.id);
  f.value.policy.enabled=false;await assert.rejects(f.registry.describe(req,session.id));wait.resolve();await settle();
  assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,0);
});
test('opening, renewing and closing sessions cannot delay the access checks of the others',async()=>{
  for(const busy of ['issue','renew','end']){
    const f=fixture(),req=f.create(),open=await f.registry.launch(req,selection),other=await f.registry.launch(req,selection),wait=deferred();let denied=false;
    f.registry.ownTunnel(req,open.id,{deny(){denied=true;},async close(){}});f.advance(9000);f.beat(req);f.tick();await settle();f.advance(15000);f.beat(req);f.tick();await settle();
    f.options[busy]=()=>wait.promise;f.options.gateway=()=>wait.promise;
    const work=busy==='issue'?f.registry.launch(req,selection):busy==='renew'?f.registry.renew(req,other.id):f.registry.end(req,other.id),done=Promise.allSettled([work]);await settle();
    // The helper is busy for seconds. A session whose access is taken away still closes at the next check.
    f.advance(16000);f.tick();await settle();assert.equal(denied,false);
    f.value.policy.enabled=false;f.advance(17000);f.tick();await settle();assert.equal(denied,true);assert.throws(()=>f.registry.ownTunnel(req,open.id,{deny(){},async close(){}}));
    f.options.gateway=null;wait.resolve();await done;await settle();assert.equal(f.registry.state,'OPEN');
  }
});
test('deferring periodic validation cannot extend an expired browser proof',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();
  f.options.validate=()=>wait.promise;
  const first=f.registry.authorize(req,session.id),second=f.registry.authorize(req,session.id);
  await settle();f.advance(30000);f.tick();wait.resolve();
  const results=await Promise.allSettled([first,second]);
  assert.ok(results.every(result=>result.status==='rejected'));
  assert.throws(()=>f.beat(req));
  await settle();assert.equal(f.registry.retainedSessionCount,0);
});
test('duplex traffic waits within its original budget while the regular check of its session is running',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();
  f.options.validate=()=>wait.promise;f.advance(1000);f.tick();await settle();
  const upstream=f.registry.authorize(req,session.id);
  const browser=Promise.resolve().then(()=>f.registry.authorize(req,session.id));
  const results=Promise.allSettled([upstream,browser]);await settle();
  // HW-22: a caller never joins a check that started before its own call.
  assert.equal(f.effects.filter(value=>value[0]==='validate').length,2);
  wait.resolve();assert.ok((await results).every(value=>value.status==='fulfilled'));
  assert.equal(f.effects.filter(value=>value[0]==='validate').length,3);
  await f.registry.end(req,session.id);
});
test('every open session has its access checked each second, and the helper is asked once for all of them',async()=>{
  const f=fixture(),req=f.create(),sessions=[],count=name=>f.effects.filter(value=>value[0]===name).length;
  for(let index=0;index<33;index++)sessions.push(await f.registry.launch(req,selection));
  for(let at=1000;at<=9000;at+=1000){f.advance(at);f.beat(req);f.tick();for(let turn=0;turn<80;turn++)await settle();}
  assert.equal(count('validate'),33*9);assert.equal(count('gateway'),9);assert.equal(f.registry.state,'OPEN');
  // A second sweep within the same second asks nothing again.
  f.advance(9250);f.tick();await settle();assert.equal(count('validate'),33*9);assert.equal(count('gateway'),9);
  for(const session of sessions)await f.registry.end(req,session.id);
  f.advance(10000);f.beat(req);f.tick();await settle();assert.equal(count('gateway'),9);
});
test('a gateway check that waited too long is started again, and one that failed ends every session',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),lease=f.registry.ownTunnel(req,session.id,{deny(){},async close(){}}),count=()=>f.effects.filter(value=>value[0]==='gateway').length;
  f.options.gateway=async()=>{throw new Error('GW_NATIVE_CLIENT_REJECTED');};
  for(const at of [1000,2000,3000]){f.advance(at);f.beat(req);f.tick();await settle();await lease.authorize(5000);}
  assert.equal(count(),3);assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,1);
  f.options.gateway=async()=>{f.client.state='HOLD';throw new Error('GW_NATIVE_CLIENT_REJECTED');};
  f.advance(4000);f.beat(req);f.tick();await settle();assert.equal(f.registry.state,'HOLD');await assert.rejects(lease.authorize(5000));
});
test('proof and clock failures during validation cannot publish a late success',async()=>{
  for(const value of [10000,-1,NaN]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);f.options.validate=async()=>f.advance(value);
    await assert.rejects(f.registry.authorize(req,session.id));
    if(value===10000){await settle();assert.equal(f.registry.retainedSessionCount,0);}
    else{assert.equal(f.registry.state,'HOLD');assert.equal(f.registry.retainedSessionCount,1);}
  }
});
test('bounded ownership rejects excess sessions browsers and tunnel resources before effects',async()=>{
  const f=fixture(),req=f.create();for(let i=0;i<64;i++)await f.registry.launch(req,selection);
  await assert.rejects(f.registry.launch(req,selection));assert.equal(f.effects.length,64);
  for(let i=1;i<64;i++)f.create();assert.throws(f.create);
  const g=fixture(),r=g.create(),s=await g.registry.launch(r,selection),owner=()=>({deny(){},async close(){}});
  g.registry.ownTunnel(r,s.id,owner());g.registry.ownTunnel(r,s.id,owner());assert.throws(()=>g.registry.ownTunnel(r,s.id,owner()));
});
test('only an exact protected HTTPS default-port origin can construct the private registry',()=>{
  for(const approvedOrigin of ['http://hyperwatch.test','https://hyperwatch.test:8443','https://hyperwatch.test/','https://USER@hyperwatch.test','https://localhost','https://hyperwatch.test/path']){
    assert.throws(()=>createGatewaySessionRegistry({nativeClient:{},readCurrent:async()=>{},approvedOrigin}));
  }
});
test('idle watchdog checks current policy and native worker even with no frames or browser traffic',async()=>{
  for(const mode of ['policy','worker']){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);let denied=false;
    f.registry.ownTunnel(req,session.id,{deny(){denied=true;},async close(){}});
    if(mode==='policy')f.value.policy.enabled=false;
    else f.options.gateway=async()=>{f.client.state='HOLD';throw new Error('PRIVATE_WORKER');};
    f.advance(1000);f.tick();await settle();assert.equal(denied,true);
    if(mode==='worker'){assert.equal(f.registry.state,'HOLD');assert.equal(f.registry.retainedSessionCount,1);}
    else assert.equal(f.registry.retainedSessionCount,0);
  }
});
test('global recovery waits for in-flight validation and concurrent recoveries share exactly one cleanup',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),entered=deferred(),wait=deferred();
  f.options.validate=async()=>{entered.resolve();await wait.promise;};
  const validation=f.registry.authorize(req,session.id),rejected=assert.rejects(validation);await entered.promise;
  const first=f.registry.recoverAndClose(),second=f.registry.recoverAndClose();assert.equal(first,second);
  await settle();assert.equal(f.effects.filter(value=>value[0]==='recover').length,0);
  wait.resolve();await rejected;await first;assert.equal(f.effects.filter(value=>value[0]==='recover').length,1);
  assert.equal(f.registry.state,'CLOSED');await f.registry.recoverAndClose();assert.equal(f.effects.filter(value=>value[0]==='recover').length,1);
});
test('a failed ordinary stop closes native resources while keeping the stopped state unconfirmed',async()=>{
  const f=fixture();
  f.options.stop=async()=>{throw new Error('native stop failed');};
  await assert.rejects(f.registry.recoverAndClose({stopRuntime:true}),/GW_SESSION_REJECTED/);
  await assert.rejects(f.registry.recoverAndClose({stopRuntime:true}),/GW_SESSION_REJECTED/);
  assert.deepEqual(f.effects.map(([phase])=>phase),['cancel','stop','recover']);
  assert.equal(f.client.state,'CLOSED');
});
test('native renewal waits until it is due and sign-off during its await cannot publish late authority',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);
  // Fresh proof is independent of the original native grant age.
  f.advance(9000);f.beat(req);f.advance(15000);f.beat(req);
  const entered=deferred(),wait=deferred();f.options.renew=async()=>{entered.resolve();await wait.promise;};
  const renewal=f.registry.renew(req,session.id),rejected=assert.rejects(renewal);await entered.promise;
  const signoff=f.registry.signOff(req);wait.resolve();await rejected;await signoff;
  assert.equal(f.effects.filter(value=>value[0]==='renew').length,1);assert.equal(f.registry.retainedSessionCount,0);
});
test('a deferred renewal keeps its session only while it can still be retried',async()=>{
  for(const retryable of [true,false]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);
    f.advance(9000);f.beat(req);f.advance(15000);f.beat(req);
    f.options.retryable=retryable;f.options.renew=async()=>{throw Object.assign(new Error('GW_RENEWAL_DEFERRED'),{code:'GW_RENEWAL_DEFERRED'});};
    if(retryable){
      assert.deepEqual(await f.registry.renew(req,session.id),{renewAfterMilliseconds:250});
      f.options.renew=null;assert.equal((await f.registry.renew(req,session.id)).renewAfterMilliseconds,15000);await f.registry.end(req,session.id);
    }else{await assert.rejects(f.registry.renew(req,session.id));await settle();assert.equal(f.registry.retainedSessionCount,0);}
    assert.equal(f.registry.state,'OPEN');
  }
});
test('a window that stops renewing loses only its own session, while its grant can still be closed',async()=>{
  const f=fixture(true);await f.client.open();await f.client.start();const req=f.create(),paused=await f.registry.launch(req,selection),open=await f.registry.launch(req,selection);let denied=0,closed=0;
  f.registry.ownTunnel(req,paused.id,{deny(){denied++;},async close(){closed++;}});
  // The other window keeps the shared heartbeat fresh and renews in time.
  for(const at of [3000,6000,9000,12000,15000,17900]){f.advance(at);f.beat(req);if(at===12000)await f.registry.renew(req,open.id);f.tick();await settle();}
  assert.equal(f.registry.retainedSessionCount,2);assert.equal(denied,0);
  f.advance(18100);f.beat(req);f.tick();await settle();
  assert.equal(denied,1);assert.equal(closed,1);assert.equal(f.registry.retainedSessionCount,1);
  assert.equal(f.registry.state,'OPEN');assert.equal(f.client.state,'RUNNING');assert.equal((await f.registry.describe(req,open.id)).id,open.id);
  assert.deepEqual(f.history.map(value=>[value.event,value.id]),[['started',paused.id],['started',open.id],['ended',paused.id]]);
});
test('a throwing synchronous tunnel deny latches every other session before returning',async()=>{
  const f=fixture(),a=f.create(),b=f.create(),first=await f.registry.launch(a,selection),second=await f.registry.launch(b,selection);let otherDenied=false;
  f.registry.ownTunnel(a,first.id,{deny(){throw new Error('PRIVATE_DENY');},async close(){}});
  f.registry.ownTunnel(b,second.id,{deny(){otherDenied=true;},async close(){}});
  await assert.rejects(f.registry.end(a,first.id));assert.equal(otherDenied,true);assert.equal(f.registry.state,'HOLD');
});
test('same-SID Reader demotion revokes immediately while a foreign SID cannot revoke',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);let denied=false;
  f.registry.ownTunnel(req,session.id,{deny(){denied=true;},async close(){}});
  assert.throws(()=>f.beat({...req,principal:{...principal,sid:'S-1-5-21-1001-2002-3003-1005',role:'Reader'}}));assert.equal(denied,false);
  assert.throws(()=>f.beat({...req,principal:{...principal,role:'Reader'}}));assert.equal(denied,true);await settle();
});
test('global recovery drains an existing sign-off tunnel close rather than closing it concurrently',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),entered=deferred(),wait=deferred();let closes=0;
  f.registry.ownTunnel(req,session.id,{deny(){},async close(){closes++;entered.resolve();await wait.promise;}});
  const signoff=f.registry.signOff(req),signoffRejected=assert.rejects(signoff);await entered.promise;
  const recovery=f.registry.recoverAndClose();await settle();assert.equal(closes,1);assert.equal(f.effects.filter(value=>value[0]==='recover').length,0);
  wait.resolve();await signoffRejected;await recovery;assert.equal(closes,1);assert.equal(f.registry.state,'CLOSED');
});
test('pending authorization admission is finite and excess requests cannot reach native IPC',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();f.options.validate=async()=>wait.promise;
  const waiting=Array.from({length:256},()=>f.registry.authorize(req,session.id));await settle();
  await assert.rejects(f.registry.authorize(req,session.id));assert.equal(f.effects.filter(value=>value[0]==='validate').length,1);
  wait.resolve();await Promise.all(waiting);assert.equal(f.effects.filter(value=>value[0]==='validate').length,2);
  await f.registry.end(req,session.id);
});
test('concurrent callers share one native check that starts after their own call (HW-22)',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),gates=Array.from({length:4},deferred);let calls=0;
  f.options.validate=()=>gates[calls++].promise;
  const first=f.registry.authorize(req,session.id);await settle();assert.equal(calls,1);
  const later=Array.from({length:3},()=>f.registry.authorize(req,session.id));await settle();assert.equal(calls,1);
  gates[0].resolve();await first;await settle();assert.equal(calls,2);
  let settled=false;Promise.all(later).then(()=>{settled=true;});await settle();assert.equal(settled,false);
  gates[1].resolve();await Promise.all(later);assert.equal(calls,2);await f.registry.end(req,session.id);
});
test('a queued native check cannot rebase its deadline or bypass browser revocation',async()=>{
  for(const mode of ['deadline','revocation']){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();f.options.validate=()=>wait.promise;
    const first=f.registry.authorize(req,session.id),second=f.registry.authorize(req,session.id),third=f.registry.authorize(req,session.id);
    const outcome=Promise.allSettled([first,second,third]);await settle();
    if(mode==='deadline')f.advance(4901);else{f.advance(30000);f.tick();}
    wait.resolve();const results=await outcome;assert.equal(results[2].status,'rejected');
    assert.equal(f.effects.filter(value=>value[0]==='validate').length,1);
    await f.registry.recoverAndClose();
  }
});
test('a timed-out close that succeeds later is consumed during recovery without a duplicate close effect',{timeout:10000},async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();let closes=0;
  f.registry.ownTunnel(req,session.id,{deny(){},async close(){closes++;await wait.promise;}});
  await assert.rejects(f.registry.end(req,session.id));assert.equal(f.registry.state,'HOLD');assert.equal(f.registry.retainedSessionCount,1);
  wait.resolve();await settle();await f.registry.recoverAndClose();assert.equal(closes,1);assert.equal(f.registry.retainedSessionCount,0);
});
test('browser creation and heartbeat require actual finite fresh authentication timestamps rather than body completion time',async()=>{
  for(const authenticatedAt of [undefined,null,'0',NaN,Infinity,-1,1]){
    const f=fixture();assert.throws(()=>f.registry.createBrowser({...f.request,authenticatedAt}));assert.equal(f.registry.retainedBrowserCount,0);
  }
  const f=fixture();f.advance(2000);const response=f.registry.createBrowser({...f.request,authenticatedAt:0});
  const req={...f.request,cookie:response.setCookie.split(';',1)[0],authenticatedAt:2000};f.advance(30000);
  assert.throws(()=>f.beat({...req,authenticatedAt:30000}));assert.equal(f.registry.retainedBrowserCount,0);
});
test('a delayed or reordered authenticated HTTP request cannot rebase or move backwards the proof of a browser',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);
  f.advance(9000);f.beat({...req,authenticatedAt:8500});
  f.advance(9500);f.beat({...req,authenticatedAt:8000});
  f.tick();await settle();f.advance(38499);await f.registry.authorize({...req,authenticatedAt:28500},session.id);
  f.advance(58499);f.beat({...req,authenticatedAt:48500});f.advance(78500);await assert.rejects(f.registry.authorize(req,session.id));await settle();assert.equal(f.registry.retainedSessionCount,0);
});
test('an owned tunnel cannot join another session or be reused after closure; its private failure lease revokes synchronously',async()=>{
  const f=fixture(),req=f.create(),a=await f.registry.launch(req,selection),b=await f.registry.launch(req,selection);let denies=0,closes=0;
  const resource={deny(){denies++;},async close(){closes++;}},lease=f.registry.ownTunnel(req,a.id,resource);
  assert.throws(()=>f.registry.ownTunnel(req,b.id,resource));lease.revoke();assert.throws(lease.assertLive);assert.equal(denies,1);
  await settle();assert.equal(closes,1);assert.throws(()=>f.registry.ownTunnel(req,b.id,resource));await f.registry.authorize(req,b.id);
});


test('private upstream custody exposes callbacks without leaking grant material and rejects foreign owners',async()=>{
  const f=fixture(),request=f.create(),session=await f.registry.launch(request,selection);
  for(const callbacks of [{},{onMessage(){},onFailure(){},url:'foreign'},{onMessage:true,onFailure(){}}])assert.throws(()=>f.registry.createUpstream(request,session.id,callbacks));
  const foreign={...request,principal:{...principal,sid:'S-1-5-21-1001-2002-3003-1005'}};
  assert.throws(()=>f.registry.createUpstream(foreign,session.id,{onMessage(){},onFailure(){}}));
  const resource={deny(){},async close(){}},lease=f.registry.ownTunnel(request,session.id,resource);
  await lease.authorize();const upstream=f.registry.createUpstream(request,session.id,{onMessage(){},onFailure(){}});
  // The native client takes exactly these.
  assert.deepEqual(Object.keys(upstream.callbacks),['authorize','assertForward','assertFresh','clock','onMessage','onFailure']);
  assert.equal(typeof upstream.callbacks.assertForward,'function');upstream.callbacks.assertForward();
  f.beat(request);f.advance(30000);assert.throws(lease.assertLive);await assert.rejects(lease.authorize());
  await settle();assert.equal(f.registry.retainedSessionCount,0);
});

test('private upstream failure synchronously revokes both owned legs before asynchronous cleanup',async()=>{
  const f=fixture(),request=f.create(),session=await f.registry.launch(request,selection);let denies=0,failures=0;
  const lease=f.registry.ownTunnel(request,session.id,{deny(){denies++;},async close(){}});
  const upstream=f.registry.createUpstream(request,session.id,{onMessage(){},onFailure(){failures++;}});
  upstream.callbacks.onFailure();assert.equal(denies,1);assert.equal(failures,1);assert.throws(lease.assertLive);
  await settle();assert.equal(f.registry.retainedSessionCount,0);
});

test('Disconnect joins transport teardown and the owning browser can read the confirmed closure once teardown finishes',async()=>{
  const f=fixture(),owner=f.create(),other=f.create(),session=await f.registry.launch(owner,selection);
  const nativeEnd=deferred(),entered=deferred();
  f.options.end=async()=>{entered.resolve();await nativeEnd.promise;};
  const tunnel=f.registry.ownTunnel(owner,session.id,{deny(){},async close(){}});
  tunnel.revoke();await entered.promise;
  let confirmed=false;
  const acknowledgement=f.registry.end(owner,session.id).then(()=>{confirmed=true;});
  await assert.rejects(f.registry.end(other,session.id));
  await assert.rejects(f.registry.authorize(owner,session.id));
  assert.equal(confirmed,false);
  nativeEnd.resolve();await acknowledgement;
  assert.equal(f.registry.retainedSessionCount,0);
  await f.registry.end(owner,session.id);
  await assert.rejects(f.registry.end(other,session.id));
  await assert.rejects(f.registry.end({...owner,principal:{...principal,sid:'S-1-5-21-1001-2002-3003-1005'}},session.id));
  assert.equal(f.effects.filter(value=>value[0]==='end').length,1);
  f.advance(9000);f.beat(owner);
  f.advance(10000);await assert.rejects(f.registry.end(owner,session.id));
});

test('a failed native closure leaves no acknowledgement for an already revoked tunnel',async()=>{
  const f=fixture(),owner=f.create(),session=await f.registry.launch(owner,selection);
  const nativeEnd=deferred(),entered=deferred();
  f.options.end=async()=>{entered.resolve();await nativeEnd.promise;};
  f.registry.ownTunnel(owner,session.id,{deny(){},async close(){}}).revoke();
  await entered.promise;
  const acknowledgement=assert.rejects(f.registry.end(owner,session.id));
  nativeEnd.reject(new Error('PRIVATE_CLOSE_FAILURE'));await acknowledgement;
  assert.equal(f.registry.state,'HOLD');
  await assert.rejects(f.registry.end(owner,session.id));
  assert.equal(f.effects.filter(value=>value[0]==='end').length,1);
});


test('actual native epoch prevents policy-read latency from scheduling renewal too early',async()=>{
  const f=fixture(true);await f.client.open();await f.client.start();const req=f.create();let reads=0;
  f.options.read=async()=>{if(++reads===1)f.advance(1000);};
  const session=await f.registry.launch(req,selection);f.advance(9000);f.beat(req);f.advance(10000);
  const view=await f.registry.describe(req,session.id);assert.equal(view.renewAfterMilliseconds,1000);
  assert.equal(view.vmName,'VM');assert.equal(view.clusterName,'Cluster');assert.deepEqual(Object.keys(view),['id','clusterId','vmId','state','vmName','clusterName','renewAfterMilliseconds','clipboardPaste']);
  f.advance(11000);const renewed=await f.registry.renew(req,session.id);assert.equal(renewed.renewAfterMilliseconds,40000);assert.equal(f.posts,1);
  assert.equal((await f.registry.describe(req,session.id)).renewAfterMilliseconds,40000);await f.registry.end(req,session.id);
});

test('the view says whether the policy of its session allows to paste, and a changed policy ends the session (HW-019)',async()=>{
  for(const allowed of [true,false]){
    const f=fixture();f.value.policy.redirection.clipboardPaste=allowed;const req=f.create(),session=await f.registry.launch(req,selection);
    assert.equal(f.effects.find(([name])=>name==='issue')[1].paste,allowed);
    for(let count=0;count<2;count++)assert.equal((await f.registry.describe(req,session.id)).clipboardPaste,allowed);
    f.value.policy.redirection.clipboardPaste=!allowed;await assert.rejects(f.registry.describe(req,session.id));await settle();assert.equal(f.registry.retainedSessionCount,0);
  }
});

test('view metadata requires the exact current browser and native validation; supplied budgets remain finite',async()=>{
  const f=fixture(),req=f.create(),other=f.create(),session=await f.registry.launch(req,selection);
  await assert.rejects(f.registry.describe(other,session.id));
  for(const value of [NaN,Infinity,99,8001,'5000',null]){
    await assert.rejects(f.registry.describe(req,session.id,value));await assert.rejects(f.registry.renew(req,session.id,value));
  }
  const view=await f.registry.describe(req,session.id,700);assert.equal(view.renewAfterMilliseconds,15000);
  f.options.validate=async()=>f.advance(700);
  await assert.rejects(f.registry.describe(req,session.id,700));await settle();assert.equal(f.registry.retainedSessionCount,0);
});


test('a second managed viewer reuses the current exact browser cookie without invalidating an already active session',async()=>{
  const f=fixture(),req=f.create(),first=await f.registry.launch(req,selection);
  const cookie=f.registry.createBrowser(req).setCookie.split(';',1)[0];assert.equal(cookie,req.cookie);assert.equal(f.registry.retainedBrowserCount,1);
  const second=await f.registry.launch({...req,cookie},selection);await f.registry.authorize(req,first.id);await f.registry.authorize({...req,cookie},second.id);
  assert.equal(f.registry.retainedSessionCount,2);await f.registry.signOff(req);assert.equal(f.registry.retainedSessionCount,0);
});

test('expired or foreign SID browser cookies may start a new isolated browser but never adopt an old session',async()=>{
  for(const change of ['expired','foreign']){
    const f=fixture(),req=f.create(),first=await f.registry.launch(req,selection);
    if(change==='expired')f.advance(30000);
    const request={...req,get authenticatedAt(){return change==='expired'?30000:0;},principal:change==='foreign'?{...principal,sid:'S-1-5-21-1001-2002-3003-1005'}:principal};
    const cookie=f.registry.createBrowser(request).setCookie.split(';',1)[0];assert.notEqual(cookie,req.cookie);
    await assert.rejects(f.registry.authorize({...request,cookie},first.id));await f.registry.recoverAndClose();
  }
});

test('duplicate or malformed retained browser cookies cannot silently rotate active browser ownership',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);
  for(const cookie of [req.cookie+'; '+req.cookie,req.cookie+'=',req.cookie.replace('Gateway=','Gateway="')])assert.throws(()=>f.registry.createBrowser({...req,cookie}));
  await f.registry.authorize(req,session.id);assert.equal(f.registry.retainedBrowserCount,1);await f.registry.end(req,session.id);
});


test('same-SID Reader browser reinitialization latches an existing tunnel before rejection while a foreign SID cannot revoke it',async()=>{
  for(const same of [false,true]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);let denied=0;
    const lease=f.registry.ownTunnel(req,session.id,{deny(){denied++;},async close(){}});
    const demoted={...req,principal:{...principal,role:'Reader',sid:same?principal.sid:'S-1-5-21-1001-2002-3003-1005'}};
    assert.throws(()=>f.registry.createBrowser(demoted));assert.equal(denied,same?1:0);
    if(same)assert.throws(lease.assertLive);else lease.assertLive();
    await f.registry.recoverAndClose();
  }
});

test('relayed tunnel data uses the session verification and makes no native call per message (HW-22)',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);
  const lease=f.registry.ownTunnel(req,session.id,{deny(){},async close(){}}),before=f.effects.filter(value=>value[0]==='validate').length;
  for(let i=0;i<100;i++)await lease.authorize(5000);
  assert.equal(f.effects.filter(value=>value[0]==='validate').length,before);
  // The regular checks refresh the session while the browser proof stays fresh.
  for(const at of [3000,6000,9000,12000,15000]){f.advance(at);f.beat(req);f.tick();await settle();await lease.authorize(5000);}
  for(const name of ['validate','gateway'])assert.equal(f.effects.filter(value=>value[0]===name).length,5);
  await f.registry.end(req,session.id);
});
test('a session pauses while its access or the gateway was not checked recently, and is closed after thirty seconds',async()=>{
  const original=log.warn,lines=[];log.warn=(...args)=>lines.push(args);
  const stale=()=>lines.some(args=>args[0]==='GW_TRANSPORT_FAILURE' && args[1]==='session-check-stale');
  try{for(const check of ['validate','gateway'])for(const late of [20000,30000]){
    lines.length=0;
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),wait=deferred();
    const lease=f.registry.ownTunnel(req,session.id,{deny(){},async close(){}});
    f.options[check]=()=>wait.promise;f.advance(1000);f.tick();await settle();
    for(const at of [4000,7000,8999]){f.advance(at);assert.deepEqual(f.beat(req),[{id:session.id,paused:false}]);f.tick();await settle();await lease.authorize(5000);}
    f.advance(9000);assert.deepEqual(f.beat(req),[{id:session.id,paused:true}]);
    let answer=null;const relayed=lease.authorize(5000).then(()=>{answer='passed';},()=>{answer='closed';});
    for(let at=12000;at<late;at+=3000){f.advance(at);f.beat(req);f.tick();await settle();assert.throws(lease.assertFresh);lease.assertLive();}
    assert.equal(answer,null);f.advance(late);f.beat(req);
    if(late<30000){
      f.options[check]=null;wait.resolve();for(let count=0;count<9;count++)await settle();f.tick();await relayed;
      assert.equal(answer,'passed');lease.assertFresh();assert.deepEqual(f.beat(req),[{id:session.id,paused:false}]);assert.equal(stale(),false);
      await f.registry.end(req,session.id);assert.deepEqual(f.beat(req),[]);
    }else{
      f.tick();await relayed;assert.equal(answer,'closed');assert.ok(stale());wait.resolve();for(let count=0;count<9;count++)await settle();
    }
    assert.equal(f.registry.retainedSessionCount,0);
  }}finally{log.warn=original;}
});
test('a heartbeat names only the open sessions of its own browser',async()=>{
  const f=fixture(),req=f.create(),other=f.create(),first=await f.registry.launch(req,selection),second=await f.registry.launch(req,selection),foreign=await f.registry.launch(other,selection);
  assert.deepEqual(f.beat(req).map(value=>value.id),[first.id,second.id]);assert.deepEqual(f.beat(other),[{id:foreign.id,paused:false}]);
  await f.registry.end(req,first.id);assert.deepEqual(f.beat(req),[{id:second.id,paused:false}]);
});
test('the session of a silent browser pauses with its own clock and goes on with the next request',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),order=[];
  const lease=f.registry.ownTunnel(req,session.id,{deny(){order.push('deny');},async close(){}});
  const upstream=f.registry.createUpstream(req,session.id,{onMessage(){},onFailure(){}}).callbacks;
  const checks=()=>f.effects.filter(value=>value[0]==='validate').length;
  f.advance(8999);await lease.authorize(5000);assert.equal(lease.clock(),8999);assert.equal(lease.pausedMilliseconds(),0);
  f.advance(9500);lease.assertFresh();let passed=0;
  const waiting=[lease.authorize(5000),upstream.authorize(5000)].map(work=>work.then(()=>passed++));
  for(const at of [10000,15000,21000]){
    f.advance(at);const before=checks();f.tick();await settle();
    // Nothing passes, no time runs out, and the access is still checked.
    assert.equal(checks(),before+1);assert.throws(lease.assertFresh);assert.throws(upstream.assertFresh);lease.assertLive();
    assert.equal(lease.clock(),9000);assert.equal(upstream.clock(),9000);assert.equal(lease.pausedMilliseconds(),at-9000);
  }
  assert.equal(passed,0);f.advance(21500);f.beat(req);await Promise.all(waiting);
  lease.assertFresh();upstream.assertFresh();assert.equal(lease.pausedMilliseconds(),12500);
  f.advance(22500);assert.equal(lease.clock(),10000);assert.deepEqual(order,[]);
  // Any authenticated request of the page counts, not only its heartbeat.
  f.advance(40000);f.tick();await settle();assert.throws(lease.assertFresh);await f.registry.authorize(req,session.id);await lease.authorize(5000);
  await f.registry.end(req,session.id);
});
test('a silent window pauses and closes on its own while another window of the same browser stays open',async()=>{
  const original=log.warn,lines=[];log.warn=(...args)=>lines.push(args);
  try{
    const f=fixture(),req=f.create(),silent=await f.registry.launch(req,selection),active=await f.registry.launch(req,selection),order=[];
    const own=session=>f.registry.ownTunnel(req,session.id,{deny(){order.push(session===silent?'silent':'active');},async close(){}});
    const quiet=own(silent),open=own(active),upstream=f.registry.createUpstream(req,silent.id,{onMessage(){},onFailure(){}}).callbacks;
    let passed=null;
    for(let at=1000;at<=30000;at+=1000){
      f.advance(at);const known=f.registry.heartbeat(req,active.id);f.tick();for(let turn=0;turn<9;turn++)await settle();
      // The other window is confirmed all the time.
      open.assertFresh();await open.authorize(5000);assert.equal(open.pausedMilliseconds(),0);
      if(at<30000)assert.deepEqual(known,[{id:silent.id,paused:at>=9000},{id:active.id,paused:false}],String(at));
      if(at<9000)await quiet.authorize(5000);
      else if(passed===null){passed='waiting';quiet.authorize(5000).then(()=>{passed='passed';},()=>{passed='closed';});}
      if(at<10000){quiet.assertFresh();upstream.assertFresh();}
      else{assert.throws(quiet.assertFresh);assert.throws(upstream.assertFresh);}
    }
    // Nothing passed for the silent window, and it is gone after thirty seconds.
    assert.equal(passed,'closed');assert.deepEqual(order,['silent']);assert.throws(quiet.assertLive);open.assertLive();
    assert.deepEqual(f.registry.heartbeat(req,active.id),[{id:active.id,paused:false}]);assert.equal(f.registry.retainedSessionCount,1);
    assert.deepEqual(lines.filter(args=>args[0]==='GW_TRANSPORT_FAILURE').map(args=>args[1]),['session-window-stale']);
    // A window that comes back too late learns that its session is gone, and keeps no other one alive.
    for(const at of [38000,40000]){f.advance(at);assert.equal(f.registry.heartbeat(req,silent.id).length,1);}
    assert.throws(open.assertFresh);await f.registry.end(req,active.id);assert.equal(f.registry.state,'OPEN');
  }finally{log.warn=original;}
});
test('neither a new window, a launch nor a foreign report confirms another session',async()=>{
  const f=fixture(),req=f.create(),other=f.create(),session=await f.registry.launch(req,selection),foreign=await f.registry.launch(other,selection);
  const lease=f.registry.ownTunnel(req,session.id,{deny(){},async close(){}});
  for(const at of [1000,2000,3000,4000,5000,6000,7000,8000,9000]){f.advance(at);f.tick();await settle();}
  f.registry.createBrowser(req);const second=await f.registry.launch(req,selection);
  assert.throws(()=>f.registry.heartbeat(req));assert.throws(()=>f.registry.heartbeat(req,'x'));
  assert.deepEqual(f.registry.heartbeat(req,foreign.id),[{id:session.id,paused:true},{id:second.id,paused:false}]);
  assert.deepEqual(f.registry.heartbeat(other,session.id),[{id:foreign.id,paused:true}]);
  f.advance(10000);assert.throws(lease.assertFresh);
  // Its own report is enough, and the eight hours of the browser still count for all.
  assert.deepEqual(f.registry.heartbeat(req,session.id)[0],{id:session.id,paused:false});lease.assertFresh();
  await f.registry.signOff(req);assert.equal(f.registry.retainedSessionCount,1);
});
test('removed access closes a paused session at the next check, without the browser',async()=>{
  for(const remove of [f=>{f.value.policy.enabled=false;},f=>{f.value.policy.allowOperator=false;},f=>{f.value.vmState='off';},f=>{f.value.certificate=null;}]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),order=[];
    const lease=f.registry.ownTunnel(req,session.id,{deny(){order.push('deny');},async close(){order.push('close');}});
    f.advance(15000);f.tick();await settle();const waiting=assert.rejects(lease.authorize(5000));await settle();assert.deepEqual(order,[]);
    remove(f);f.advance(16000);f.tick();await waiting;for(let count=0;count<9;count++)await settle();
    assert.deepEqual(order,['deny','close']);assert.equal(f.registry.retainedSessionCount,0);assert.equal(f.registry.state,'OPEN');
  }
});

const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
// Moves the clock like an open page does: with heartbeats, and with every session checked.
const live=async(f,req,until)=>{
  while(req.authenticatedAt<until){f.advance(Math.min(until,req.authenticatedAt+3000));f.beat(req);f.tick();for(let count=0;count<40;count++)await settle();}
};
// A launch that holds up everything behind it until it is released.
const holdLaunch=async(f,req)=>{
  const entered=deferred(),wait=deferred();f.options.issue=async()=>{entered.resolve();await wait.promise;};
  const launch=f.registry.launch(req,selection);await entered.promise;f.options.issue=null;return async()=>{wait.resolve();await launch;};
};
const mutations=f=>f.effects.map(value=>value[0]).filter(name=>['issue','renew','end'].includes(name));
test('closes and renewals take turns before a waiting launch, so that no grant runs out in the queue',async()=>{
  const f=fixture(),req=f.create(),sessions=[];for(let count=0;count<4;count++)sessions.push((await f.registry.launch(req,selection)).id);
  await live(f,req,15000);f.effects.length=0;const release=await holdLaunch(f,req);
  const work=[f.registry.launch(req,selection),f.registry.renew(req,sessions[0]),f.registry.renew(req,sessions[1]),f.registry.end(req,sessions[2]),f.registry.end(req,sessions[3])];
  await settle();await release();await Promise.all(work);
  assert.deepEqual(mutations(f),['issue','end','renew','end','renew','issue']);assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,4);
});
test('renewals that gave up waiting leave their place, so that a close always finds room',async()=>{
  const f=fixture(),req=f.create(),sessions=[];for(let count=0;count<25;count++)sessions.push((await f.registry.launch(req,selection)).id);
  await live(f,req,15000);f.options.retryable=true;const release=await holdLaunch(f,req);
  // Each request gives up after its first 20 milliseconds.
  for(let round=0;round<3;round++)for(const answer of await Promise.all(sessions.map(id=>f.registry.renew(req,id,6020))))assert.equal(answer.renewAfterMilliseconds,250);
  const closing=f.registry.end(req,sessions[0]);await settle();await release();await closing;
  assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,25);
});
test('a renewal that has to ask again goes before one that became due later',async()=>{
  const f=fixture(),req=f.create(),handles=[],sessions=[];
  for(let count=0;count<2;count++){const {id}=await f.registry.launch(req,selection);await f.registry.authorize(req,id);sessions.push(id);handles.push(f.effects.at(-1)[1]);}
  await live(f,req,15000);f.options.retryable=true;const release=await holdLaunch(f,req);
  assert.equal((await f.registry.renew(req,sessions[0],6020)).renewAfterMilliseconds,250);
  f.advance(15100);const later=f.registry.renew(req,sessions[1]);f.advance(15400);const again=f.registry.renew(req,sessions[0]);
  await settle();await release();await Promise.all([later,again]);
  assert.deepEqual(f.effects.filter(value=>value[0]==='renew').map(value=>handles.indexOf(value[1])),[0,1]);
});
test('a renewal keeps its place while the page is told to ask again, and is done without waiting for the page',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);await live(f,req,15000);f.options.retryable=true;const release=await holdLaunch(f,req);
  const renewals=()=>mutations(f).filter(name=>name==='renew').length;
  for(let round=0;round<2;round++)assert.equal((await f.registry.renew(req,session.id,6020)).renewAfterMilliseconds,250);
  await release();for(let count=0;count<9;count++)await settle();assert.equal(renewals(),1);
  // The page comes back late. The renewal is done, so it only gets the next time.
  f.advance(17000);assert.equal((await f.registry.renew(req,session.id)).renewAfterMilliseconds,13000);assert.equal(renewals(),1);
  // Its answer can get lost on the way, so asking again does no harm.
  assert.equal((await f.registry.renew(req,session.id)).renewAfterMilliseconds,13000);assert.equal(renewals(),1);await f.registry.authorize(req,session.id);
});
test('a renewal that keeps its place still needs a live browser and current access',async()=>{
  for(const lose of [f=>{f.advance(45000);f.tick();},f=>{f.value.policy.enabled=false;}]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);await live(f,req,15000);f.options.retryable=true;const release=await holdLaunch(f,req);
    assert.equal((await f.registry.renew(req,session.id,6020)).renewAfterMilliseconds,250);
    lose(f);await release().catch(()=>{});for(let count=0;count<20;count++)await settle();
    assert.equal(f.registry.state,'OPEN');await assert.rejects(f.registry.renew(req,session.id));
  }
});
test('a second renewal request of one page waits for the first one and renews nothing itself',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection),other=await f.registry.launch(req,selection);await live(f,req,15000);
  f.options.retryable=true;const release=await holdLaunch(f,req),first=f.registry.renew(req,session.id);
  assert.equal((await f.registry.renew(req,session.id)).renewAfterMilliseconds,250);
  await release();assert.equal((await first).renewAfterMilliseconds,15000);
  assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,3);await f.registry.authorize(req,other.id);
  assert.equal(f.effects.filter(value=>value[0]==='renew').length,1);
});
test('a session is opened only while the server can check the open ones in time',async()=>{
  const f=fixture(),req=f.create();await f.registry.launch(req,selection);const wait=deferred(),issued=()=>f.effects.filter(value=>value[0]==='issue').length;
  f.advance(5000);f.beat(req);f.options.gateway=()=>wait.promise;
  // The gateway was last checked five seconds ago: that check comes first.
  const second=f.registry.launch(req,selection);await settle();assert.equal(issued(),1);assert.equal(f.effects.at(-1)[0],'gateway');
  f.options.gateway=null;wait.resolve();await second;assert.equal(issued(),2);
  // A check that takes too long refuses the launch and leaves the open sessions alone.
  await live(f,req,9000);f.advance(14000);f.beat(req);const slow=deferred();f.options.gateway=()=>slow.promise;
  const refused=assert.rejects(f.registry.launch(req,selection),{code:'GW_GATEWAY_BUSY'});await settle();
  f.advance(20001);f.beat(req);f.tick();await refused;f.options.gateway=null;slow.resolve();for(let count=0;count<9;count++)await settle();
  assert.equal(issued(),2);assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,2);
});
test('a launch that waits for the checks is refused at once when every session ends',async()=>{
  const f=fixture(),req=f.create();await f.registry.launch(req,selection);f.advance(5000);f.beat(req);
  const wait=deferred();f.options.gateway=()=>wait.promise;
  const waiting=assert.rejects(f.registry.launch(req,selection));await settle();
  const recovery=f.registry.recoverAndClose();await waiting;wait.resolve();await recovery;
  assert.equal(f.effects.filter(value=>value[0]==='issue').length,1);assert.equal(f.registry.state,'CLOSED');
});
test('a clock that goes backwards refuses everything that is waiting instead of leaving it open',async()=>{
  const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);await live(f,req,15000);f.options.retryable=true;
  f.advance(19000);f.beat(req);const check=deferred();f.options.gateway=()=>check.promise;
  const waiting=[assert.rejects(f.registry.launch(req,selection)),assert.rejects(f.registry.renew(req,session.id))];await settle();
  assert.equal(mutations(f).length,1);f.advance(18000);f.tick();await Promise.all(waiting);check.resolve();
  assert.equal(f.registry.state,'HOLD');assert.equal(mutations(f).length,1);
});
test('a close does not wait for a late check of the gateway',async()=>{
  const f=fixture(),req=f.create();await f.registry.launch(req,selection);const session=await f.registry.launch(req,selection);
  f.advance(4500);f.beat(req);const stalled=deferred();f.options.gateway=()=>stalled.promise;f.effects.length=0;
  f.tick();await settle();await f.registry.end(req,session.id);assert.deepEqual(mutations(f),['end']);
  stalled.resolve();await settle();assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,1);
});
test('renewals with time to spare let late checks go first, and one that cannot wait does not',async()=>{
  for(const retryable of [true,false]){
    const f=fixture(),req=f.create(),session=await f.registry.launch(req,selection);await f.registry.launch(req,selection);await live(f,req,15000);
    // A stalled check: the gateway was last checked over four seconds ago.
    f.options.retryable=retryable;f.advance(19500);f.beat(req);const stalled=deferred();f.options.gateway=()=>stalled.promise;f.tick();await settle();
    f.effects.length=0;const renewal=f.registry.renew(req,session.id);await settle();await settle();
    assert.deepEqual(mutations(f),retryable?[]:['renew']);
    f.options.gateway=null;stalled.resolve();await renewal;assert.deepEqual(mutations(f),['renew']);assert.equal(f.registry.state,'OPEN');
  }
});
