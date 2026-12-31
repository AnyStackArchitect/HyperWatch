// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {EventEmitter} from 'node:events';
import {createGatewaySessionRegistry} from '../src/gateway-session-registry.mjs';
import {createGatewayCoreOwner} from '../src/gateway-core-owner.mjs';
import {createGatewayOwnerRecovery} from '../src/gateway-owner-recovery.mjs';
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const build=Object.freeze({sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),manifestSha256:'c'.repeat(64)});
const fakeRecovery=()=>({pendingCount:0,async describe(){return null;},async reconcile(target){assert.equal(target,null);return {owner:null,result:{closed:true}};}});
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
function fixture(){
  const effects=[],options={};let registryCount=0,owner;
  const request=()=>({url:'/api/managed-rdp/heartbeat',hyperwatchUser:{...principal},hyperwatchAuthenticatedAt:0});
  const current={observe(req){effects.push(['observe',req.hyperwatchUser.role]);},close(){effects.push('close-current');options.close?.();},readCurrent(){}};
  const native={async open(){effects.push('open');if(options.open)await options.open();},async start(){effects.push('start');},async recoverAndClose(){effects.push('recover-native');}};
  const registry={recoverAndClose(){effects.push('revoke-registry');if(options.recover)return options.recover();return Promise.resolve();}};
  const create=(approvedOrigin='https://hyperwatch.test')=>createGatewayCoreOwner({build,approvedOrigin,getCluster(){},getLatestSnapshot(){},getSetting(){},nativeFactory:()=>native,recoveryFactory:fakeRecovery,currentFactory:()=>current,
    registryFactory:()=>{registryCount++;effects.push('registry');return registry;},httpFactory:()=>{if(options.httpFactory)options.httpFactory();return async req=>{effects.push(['http',req.hyperwatchUser.role,req.hyperwatchAuthenticatedAt]);return true;};},
    tunnelFactory:()=>({http:async()=>false,upgrade:async(req,socket,head)=>{effects.push(['upgrade',req.hyperwatchUser.role,head]);return true;}})});
  owner=create();return {owner,request,effects,options,create,get registryCount(){return registryCount;}};
}

test('Core owner construction is inert and only explicit source-bound lifecycle starts a registry',async()=>{
  const f=fixture();assert.deepEqual(f.effects,[]);assert.equal(f.owner.state,'NEW');
  const start=f.owner.start();assert.equal(f.owner.start(),start);await start;assert.equal(f.owner.state,'RUNNING');
  assert.deepEqual(f.effects,['open','start','registry']);assert.equal(f.registryCount,1);await f.owner.stop();
});

test('owned HTTP and upgrade requests require an observed actual authentication and consume its immutable proof once',async()=>{
  const f=fixture();await f.owner.start();assert.equal(await f.owner.handleHttp({url:'/api/status'},{}),false);
  const req=f.request();await assert.rejects(f.owner.handleHttp(req,{}));f.owner.observeAuthenticated(req);
  req.hyperwatchUser.role='Admin';req.hyperwatchAuthenticatedAt=999;
  assert.equal(await f.owner.handleHttp(req,{}),true);assert.deepEqual(f.effects.at(-1),['http','Operator',0]);
  await assert.rejects(f.owner.handleHttp(req,{}));assert.throws(()=>f.owner.observeAuthenticated(req));
  const upgrade=f.request();f.owner.observeAuthenticated(upgrade);assert.equal(await f.owner.handleUpgrade(upgrade,{},Buffer.from('head')),true);
  assert.equal(f.effects.at(-1)[0],'upgrade');await f.owner.stop();
});

test('stop during pending open revokes source authority immediately and prevents late startup publication',async()=>{
  const f=fixture(),wait=deferred();f.options.open=()=>wait.promise;
  const start=f.owner.start(),rejected=assert.rejects(start);await tick();const stop=f.owner.stop();
  assert.equal(f.owner.state,'STOPPING');assert.ok(f.effects.includes('close-current'));assert.throws(()=>f.owner.observeAuthenticated(f.request()));
  wait.resolve();await rejected;await stop;assert.equal(f.owner.state,'CLOSED');assert.equal(f.registryCount,0);
  assert.ok(!f.effects.includes('start'));assert.equal(f.effects.at(-1),'recover-native');
});

test('failed post-start composition retains the native owner for explicit cleanup rather than reporting healthy startup',async()=>{
  const f=fixture();f.options.httpFactory=()=>{throw new Error('FACTORY_FAILURE');};await assert.rejects(f.owner.start());
  assert.equal(f.owner.state,'HOLD');assert.equal(f.registryCount,1);await f.owner.stop();
  assert.equal(f.owner.state,'CLOSED');assert.equal(f.effects.at(-1),'revoke-registry');
});

test('synchronous stop reentry shares the retained cleanup promise and failed cleanup remains HOLD until explicit retry',async()=>{
  const f=fixture();await f.owner.start();let nested;f.options.close=()=>{nested=f.owner.stop();};
  f.options.recover=()=>Promise.reject(new Error('UNKNOWN_CLOSE'));const stop=f.owner.stop();assert.equal(nested,stop);await assert.rejects(stop);assert.equal(f.owner.state,'HOLD');
  f.options.recover=null;await f.owner.stop();assert.equal(f.owner.state,'CLOSED');
});

test('stopping an inert owner never opens native state and invalid public origins fail before lifecycle',async()=>{
  const f=fixture();await f.owner.stop();assert.deepEqual(f.effects,['close-current']);
  for(const value of ['http://hyperwatch.test','https://hyperwatch.test:444','https://hyperwatch.test/','https://localhost','https://user@hyperwatch.test'])assert.throws(()=>f.create(value));
  assert.ok(!f.effects.includes('open'));
});


test('actual Core current-state registry policy and HTTP boundaries compose through owned fresh requests without native or network effects',async()=>{
  const prior=process.env.HYPERWATCH_COLLECTOR_MODE;process.env.HYPERWATCH_COLLECTOR_MODE='powershell';
  const grants=new WeakMap(),effects=[];let clock=0;
  const native={state:'NEW',async open(){native.state='OPEN';},async start(){native.state='RUNNING';},
    async issue(plan,authorize){await authorize();effects.push(['issue',plan]);const handle=Object.freeze({});grants.set(handle,authorize);return handle;},
    async validate(handle){await grants.get(handle)();},renewalDelayMilliseconds(){return 15000;},renewalRetryable(){return false;},renewalOverdue(){return false;},async checkGateway(){},gatewayCheckAge(){return 0;},async renewCoordinated(){throw new Error('NOT_DUE');},
    async end(handle){assert.ok(grants.has(handle));effects.push('end');},
    async stop(){assert.equal(native.state,'RUNNING');effects.push('stop');native.state='STOPPED';},
    async recoverAndClose(){effects.push('recover');native.state='CLOSED';},createWebSocket(){throw new Error('NO_LIVE_TRANSPORT');}};
  const at=new Date().toISOString();const cluster={name:'Cluster',enabled:true,stableIdentity:'cluster-identity',configurationRevision:'revision',endpoint:'host.test',lastSuccessfulPollAt:at};
  const snapshot={clusterIdentity:'cluster-identity',collectedAt:at,collection:{configurationRevision:'revision',mode:'powershell',endpoint:'host.test'},
    vmInventory:{complete:true,identityVerified:true,expectedIds:['vm'],observedIds:['vm'],expectedCount:1,collectedCount:1},vms:[{id:'vm',name:'VM',state:'running',ipAddresses:['10.20.30.40']}]};
  const policy={enabled:true,provider:'guacamole',baseUrl:'',allowOperator:true,tokenTtlSeconds:30,gatewayMode:'local-wsl',redirection:{clipboardCopy:false,clipboardPaste:false,printing:false,drive:false,audio:false,microphone:false}};
  const owner=createGatewayCoreOwner({build,approvedOrigin:'https://hyperwatch.test',nativeFactory:()=>native,recoveryFactory:fakeRecovery,now:()=>clock,
    getCluster:()=>cluster,getLatestSnapshot:()=>snapshot,getSetting:key=>key==='remote-access-policy'?policy:key==='remote-access-certificates'?{cluster:{vm:{target:'10.20.30.40',fingerprint:'sha256:'+'ab:'.repeat(31)+'ab'}}}:{},
    registryFactory:settings=>createGatewaySessionRegistry({...settings,schedule:()=>1,cancel(){}})});
  const request=async(path,value={},cookie='')=>{
    const req=new PassThrough({autoDestroy:false});Object.assign(req,{url:'/api/managed-rdp/'+path,method:'POST',hyperwatchUser:{...principal},hyperwatchAuthenticatedAt:clock,
      rawHeaders:['Origin','https://hyperwatch.test','Content-Type','application/json',...(cookie?['Cookie',cookie]:[])],complete:false});
    const res=new EventEmitter();Object.assign(res,{headersSent:false,destroyed:false,writableFinished:false,writeHead(status,headers){this.status=status;this.headers=headers;this.headersSent=true;},end(data){this.data=data;this.writableFinished=true;this.emit('finish');},destroy(){this.destroyed=true;this.emit('close');}});
    owner.observeAuthenticated(req);const work=owner.handleHttp(req,res);queueMicrotask(()=>{req.complete=true;req.end(JSON.stringify(value));});await work;return res;
  };
  try{
    await owner.start();const browser=await request('browser');assert.equal(browser.status,200);const cookie=browser.headers['set-cookie'].split(';',1)[0];
    const launch=await request('sessions',{clusterId:'cluster',vmId:'vm'},cookie);assert.equal(launch.status,200);const session=JSON.parse(launch.data);
    const view=await request(`sessions/${session.id}/view`,{},cookie);assert.equal(view.status,200);assert.equal(JSON.parse(view.data).vmName,'VM');
    assert.ok(!view.data.includes('10.20.30.40'));assert.equal(effects.filter(x=>Array.isArray(x)&&x[0]==='issue').length,1);
    const signoff=await request('signoff',{},cookie);assert.equal(signoff.status,200);assert.equal(effects.filter(x=>x==='end').length,1);
  }finally{await owner.stop();if(prior===undefined)delete process.env.HYPERWATCH_COLLECTOR_MODE;else process.env.HYPERWATCH_COLLECTOR_MODE=prior;}
  assert.deepEqual(effects.slice(-2),['stop','recover']);
});


test('stop before queued startup runs prevents every native opening effect and closed owner rejects the prior fulfilled start promise',async()=>{
  const f=fixture();const started=f.owner.start(),rejected=assert.rejects(started);const stop=f.owner.stop();await rejected;await stop;
  assert.equal(f.owner.state,'CLOSED');assert.deepEqual(f.effects,['close-current']);await assert.rejects(f.owner.start());
  const g=fixture();await g.owner.start();await g.owner.stop();await assert.rejects(g.owner.start());assert.equal(g.owner.state,'CLOSED');
});

test('stop reentry from a fallible composition factory cannot publish a successful RUNNING owner',async()=>{
  const f=fixture();let stop;f.options.httpFactory=()=>{stop=f.owner.stop();};await assert.rejects(f.owner.start());await stop;
  assert.equal(f.owner.state,'CLOSED');assert.equal(f.effects.filter(value=>value==='revoke-registry').length,1);
});

test('an explicit cleanup retry in the first failure callback owns a fresh settled attempt without an event-loop delay',async()=>{
  const f=fixture();await f.owner.start();let tries=0;f.options.recover=async()=>{if(++tries===1)throw new Error('UNKNOWN_CLOSE');};
  const first=f.owner.stop();await first.catch(()=>{const second=f.owner.stop();assert.notEqual(second,first);return second;});
  assert.equal(tries,2);assert.equal(f.owner.state,'CLOSED');
});


// Actual metadata recovery adapter; every effect below is a fake. No pipe,
// helper key, installed path, native factory or platform operation is used.
function startupFixture(operation='open'){
  const effects=[],options={time:0,prior:null};let recovery;
  const native={async open(){effects.push('open');if(options.open)await options.open();},
    async install(){effects.push('install');if(options.install)await options.install();},async start(){effects.push('start');},async recoverAndClose(){effects.push('cleanup-new');}};
  const owner=createGatewayCoreOwner({build,approvedOrigin:'https://hyperwatch.test',startupOperation:operation,now:()=>options.time,
    nativeFactory:()=>native,currentFactory:()=>({observe(){},close(){effects.push('deny');},readCurrent(){}}),
    recoveryFactory:(source,settings)=>recovery=createGatewayOwnerRecovery(source,{...settings,call:async(service,name,payload,budget)=>{
      effects.push({name,payload,budget});if(options.call)return options.call(name,payload,budget);
      if(name==='GatewayRuntimeDescribe')return {ok:true,result:{owner:options.prior}};
      if(options.reconcile)await options.reconcile(payload);
      return {ok:true,result:{owner:payload.owner,result:{closed:true}}};
    }}),registryFactory:()=>({async recoverAndClose(){effects.push('cleanup-registry');}}),
    httpFactory:()=>async()=>true,tunnelFactory:()=>({async http(){return false;},async upgrade(){return true;}})});
  return {owner,effects,options,get recovery(){return recovery;}};
}
const priorOwner=()=>({sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:'d'.repeat(64),helperEpoch:'e'.repeat(64)});

test('startup independently observes and reconciles exact absent or retained owner before its explicit open or install',async()=>{
  for(const operation of ['open','install'])for(const prior of [null,priorOwner()]){
    const f=startupFixture(operation);f.options.prior=prior;assert.deepEqual(f.effects,[]);
    await f.owner.start();assert.deepEqual(f.effects.map(x=>typeof x==='string'?x:x.name),['GatewayRuntimeDescribe','GatewayRuntimeReconcile',operation,'start']);
    assert.deepEqual(f.effects[0].payload,{sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:null});
    assert.deepEqual(f.effects[1].payload,{sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,owner:prior});
    if(prior)assert.ok(Object.isFrozen(f.effects[1].payload.owner));assert.equal(f.owner.state,'RUNNING');await f.owner.stop();
  }
});

test('healthy or STARTING retained root blocks new open and never falls through to install or recover-current',async()=>{
  for(const marker of ['GW_HOST_OWNER_HEALTHY','GW_HOST_REQUEST_ACTIVE','GW_HOST_OWNER_UNKNOWN']){
    const f=startupFixture();f.options.prior=priorOwner();f.options.reconcile=()=>{throw new Error(marker);};
    await assert.rejects(f.owner.start());assert.equal(f.owner.state,'HOLD');assert.equal(f.effects.length,2);
    await f.owner.stop();assert.equal(f.owner.state,'CLOSED');assert.ok(!f.effects.includes('cleanup-new'));
    await assert.rejects(f.owner.start());assert.equal(f.effects.length,3);
  }
});

test('replacement identities and mismatched reconcile receipts cannot be adopted or retried as a new startup',async()=>{
  for(const prior of [null,priorOwner()]){
    const f=startupFixture();f.options.prior=prior;const replacement={...priorOwner(),helperEpoch:'f'.repeat(64)};
    f.options.call=async name=>name==='GatewayRuntimeDescribe'?{ok:true,result:{owner:prior}}:{ok:true,result:{owner:replacement,result:{closed:true}}};
    const work=f.owner.start();await assert.rejects(work);assert.equal(f.owner.state,'HOLD');await assert.rejects(f.owner.start());assert.equal(f.effects.length,2);
    assert.deepEqual(f.effects[1].payload.owner,prior);await f.owner.stop();
  }
});

test('a failed or ambiguous opening operation never retries and never selects the other installation mode',async()=>{
  for(const operation of ['open','install']){
    const f=startupFixture(operation);f.options[operation]=()=>{throw new Error('AMBIGUOUS_OPENING');};
    await assert.rejects(f.owner.start());await assert.rejects(f.owner.start());assert.equal(f.owner.state,'HOLD');
    assert.deepEqual(f.effects.map(x=>typeof x==='string'?x:x.name),['GatewayRuntimeDescribe','GatewayRuntimeReconcile',operation]);
    await f.owner.stop();assert.equal(f.effects.at(-1),'cleanup-new');assert.equal(f.owner.state,'CLOSED');
  }
});

test('stop during reconciliation retains startup, blocks new opening and waits for its actual completion',async()=>{
  const f=startupFixture(),wait=deferred();f.options.reconcile=()=>wait.promise;
  const start=f.owner.start(),rejected=assert.rejects(start);await tick();assert.equal(f.recovery.pendingCount,1);
  let finished=false;const stop=f.owner.stop().then(()=>{finished=true;});await tick();assert.equal(finished,false);assert.equal(f.owner.state,'STOPPING');
  wait.resolve();await rejected;await stop;assert.equal(f.owner.state,'CLOSED');assert.ok(!f.effects.includes('open'));assert.ok(!f.effects.includes('cleanup-new'));
});

test('unknown timed-out preflight IPC remains owned in HOLD until underlying work settles without replay',async()=>{
  const f=startupFixture(),wait=deferred();f.options.call=()=>wait.promise;
  const original=setTimeout;globalThis.setTimeout=(fn,ms,...args)=>original(fn,Math.min(ms,20),...args);
  try{
    await assert.rejects(f.owner.start());assert.equal(f.recovery.pendingCount,1);await assert.rejects(f.owner.stop());assert.equal(f.owner.state,'HOLD');
    assert.equal(f.effects.filter(x=>typeof x==='object').length,1);
    wait.resolve({ok:true,result:{owner:null}});await tick();assert.equal(f.recovery.pendingCount,0);await f.owner.stop();assert.equal(f.owner.state,'CLOSED');
    assert.equal(f.effects.filter(x=>typeof x==='object').length,1);assert.ok(!f.effects.includes('open'));
  }finally{globalThis.setTimeout=original;}
});

test('reconciliation uses one original budget including prior Describe time and rejects stale source or late replies',async()=>{
  const f=startupFixture();f.options.call=async(name,payload)=>{
    if(name==='GatewayRuntimeDescribe'){f.options.time=4000;return {ok:true,result:{owner:null}};}
    assert.equal(f.effects.at(-1).budget.timeoutMs,656000);f.options.time=660001;return {ok:true,result:{owner:null,result:{closed:true}}};
  };
  await assert.rejects(f.owner.start());assert.equal(f.owner.state,'HOLD');assert.ok(!f.effects.includes('open'));await f.owner.stop();
  for(const prior of [{...priorOwner(),sourceTree:'f'.repeat(40)},{...priorOwner(),extra:true}]){
    const f=startupFixture();f.options.prior=prior;await assert.rejects(f.owner.start());assert.equal(f.effects.length,1);await f.owner.stop();
  }
});

test('invalid startup selectors reject before construction of an effectful dependency',()=>{
  for(const operation of ['',null,'Open','repair','auto','upgrade']){
    let touched=0;assert.throws(()=>createGatewayCoreOwner({build,approvedOrigin:'https://hyperwatch.test',startupOperation:operation,nativeFactory(){touched++;}}));assert.equal(touched,0);
  }
});

test('installed removal selection closes native state without creating a remote-session registry',async()=>{
  const effects=[];const current={observe(){throw Error('NO_AUTH_OBSERVATION');},close(){effects.push('current-close');},readCurrent(){}};
  const native={async removalOpen(){effects.push('removal-open');},async remove(){effects.push('remove');},async recoverAndClose(){effects.push('native-close');},async start(){throw Error('NO_WORKER_START');}};
  const owner=createGatewayCoreOwner({build,approvedOrigin:'https://hyperwatch.test',startupOperation:'remove',getCluster(){},getLatestSnapshot(){},getSetting(){},nativeFactory:()=>native,recoveryFactory:fakeRecovery,currentFactory:()=>current,
    registryFactory(){throw Error('NO_REGISTRY');},httpFactory(){throw Error('NO_HTTP');},tunnelFactory(){throw Error('NO_TUNNEL');}});
  await owner.start();assert.equal(owner.state,'REMOVED');assert.deepEqual(effects,['removal-open','remove','native-close']);
  assert.throws(()=>owner.observeAuthenticated({}));await assert.rejects(owner.handleHttp({url:'/api/managed-rdp/sessions'},{}));await owner.stop();assert.equal(owner.state,'CLOSED');
});

test('failed removal stages require explicit cleanup and cannot publish late activation',async()=>{
  for(const fault of ['removalOpen','remove','recoverAndClose']){
    const effects=[];let fail=true;
    const native=Object.fromEntries(['removalOpen','remove','recoverAndClose'].map(stage=>[stage,async()=>{effects.push(stage);if(stage===fault && fail)throw Error('UNKNOWN_NATIVE_STAGE');}]));
    const owner=createGatewayCoreOwner({build,approvedOrigin:'https://hyperwatch.test',startupOperation:'remove',getCluster(){},getLatestSnapshot(){},getSetting(){},nativeFactory:()=>native,recoveryFactory:fakeRecovery,
      currentFactory:()=>({close(){},observe(){},readCurrent(){}}),registryFactory(){throw Error('NO_REGISTRY');}});
    await assert.rejects(owner.start());assert.equal(owner.state,'HOLD');fail=false;await owner.stop();assert.equal(owner.state,'CLOSED');
    assert.ok(effects.filter(stage=>stage==='remove').length<=1);assert.ok(!effects.includes('install'));assert.ok(!effects.includes('start'));
  }
});
