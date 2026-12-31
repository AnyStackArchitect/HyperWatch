// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// The shipped session registry and gateway client against a helper that, like
// the Host Helper, answers one request at a time and is slow to do so.
import test,{mock} from 'node:test';
import assert from 'node:assert/strict';
import {createGatewayNativeClient} from '../src/gateway-native-client.mjs';
import {createGatewaySessionRegistry} from '../src/gateway-session-registry.mjs';
import {fakeGatewayOwnerOptions} from './fixtures/gateway-owner-options.mjs';

// The clock and every timer are virtual and advance by one millisecond at a
// time, so a busy computer cannot change the outcome and nobody waits.
let clock=0;
const now=()=>clock;
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const timed=(name,run)=>test(name,{timeout:60000},async()=>{
  mock.timers.enable({apis:['setTimeout','setInterval']});
  try{
    let finished=false;const work=run().finally(()=>{finished=true;});work.catch(()=>{});
    while(!finished){clock++;mock.timers.tick(1);await new Promise(setImmediate);}
    await work;
  }finally{mock.timers.reset();}
});
const origin='https://hyperwatch.test',selection={clusterId:'cluster',vmId:'vm'};
const principal={sid:'S-1-5-21-1001-2002-3003-1004',name:'TEST\\user',role:'Operator',authType:'windows'};
const build={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),manifestSha256:'c'.repeat(64)};

async function fixture(ttl=10){
  const times={GatewayTransportIssue:0,GatewayTransportValidate:0},hold={};let tail=Promise.resolve(),issued=0;
  // The time a request waits for the one before it counts against its timeout.
  const call=(service,operation,payload,{timeoutMs})=>{
    const answer=tail.then(async()=>{
      if(hold.operation===operation){hold.operation=null;hold.reached();await hold.released;}
      if(times[operation])await pause(times[operation]);
      if(operation==='GatewayTransportIssue')return {ok:true,result:{grantId:'33333333-3333-4333-8333-'+(++issued).toString(16).padStart(12,'0'),installationId:'44444444-4444-4444-8444-444444444444',
        sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,bundleSha256:build.manifestSha256,workerSession:'d'.repeat(64),keyGeneration:'55555555-5555-4555-8555-555555555555',
        webCertificateSha256:'e'.repeat(64),webAdmission:'f'.repeat(64),encryptedToken:Buffer.alloc(48,3).toString('base64')}};
      return {ok:true,result:{[operation==='GatewayTransportValidate'?'validated':operation==='GatewayRuntimeRecover'?'closed':'retained']:true}};
    });
    tail=answer;let timer;
    return Promise.race([answer,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('timeout')),timeoutMs);})]).finally(()=>clearTimeout(timer));
  };
  const owner=fakeGatewayOwnerOptions(build,call);
  // The gateway admission and its removal each check the grant three times.
  const checks=async(authorize,limit)=>{const end=now()+Math.min(5000,limit);for(let i=0;i<3;i++)await authorize(end-now());};
  const http={posts:0,deletes:0};
  const client=createGatewayNativeClient(build,{now,call:owner.call,lifetime:owner.lifetime,transport:(receipt,settings)=>({
    async issue(remaining){await checks(settings.authorize,remaining);http.posts++;return {authToken:'PRIVATE'};},
    async revoke(){await checks(settings.authorizeCleanup,5000);http.deletes++;},recoverManagedCleanup(){}})});
  const value={principal,selection:{...selection,clusterName:'Cluster',vmName:'VM'},eligible:true,vmState:'running',inventoryIdentity:'source',target:'10.20.30.40',certificate:'sha256:'+'ab:'.repeat(31)+'ab',
    policy:{enabled:true,provider:'guacamole',baseUrl:'',allowOperator:true,tokenTtlSeconds:ttl,gatewayMode:'local-wsl',redirection:{clipboardCopy:false,clipboardPaste:false,printing:false,drive:false,audio:false,microphone:false}}};
  const registry=createGatewaySessionRegistry({now,nativeClient:client,approvedOrigin:origin,readCurrent:async()=>value});
  await client.open();await client.start();
  const first={principal,origin,cookie:'',authenticatedAt:now()},cookie=registry.createBrowser(first).setCookie.split(';',1)[0];
  const request=()=>({principal,origin,cookie,authenticatedAt:now()});
  // The window of every open session reports for itself.
  const report=()=>{for(const {id} of registry.heartbeat(request(),'00000000-0000-4000-8000-000000000000'))registry.heartbeat(request(),id);};
  const heartbeat=setInterval(()=>{try{report();}catch{}},1000);
  return {registry,client,times,http,request,value,
    launch:()=>registry.launch(request(),selection),
    holdNext(operation){return new Promise(reached=>{hold.operation=operation;hold.reached=reached;hold.released=new Promise(resolve=>{hold.release=resolve;});});},
    release:()=>hold.release(),
    async stop(){clearInterval(heartbeat);await registry.recoverAndClose();}};
}

timed('a slow launch and a slow renewal leave every open session connected',async()=>{
  const f=await fixture(30);
  try{
    const began=now(),sessions=[];for(let i=0;i<5;i++)sessions.push((await f.launch()).id);
    f.times.GatewayTransportIssue=1000;f.times.GatewayTransportValidate=500;
    await pause(1200);
    const launched=await f.launch();
    // A third of the grant's lifetime has passed, so a renewal is due.
    await pause(Math.max(0,10200-(now()-began)));
    await f.registry.renew(f.request(),sessions[0]);
    assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,6);
    for(const id of [sessions[0],launched.id])await f.registry.authorize(f.request(),id);
  }finally{await f.stop();}
});

timed('closing a session during its launch or renewal leaves the others connected',async()=>{
  const f=await fixture();
  try{
    const other=await f.launch(),renewed=await f.launch();
    await pause(3500);
    for(const [step,operation] of [['launch','GatewayTransportIssue'],['launch','GatewayTransportValidate'],['renew','GatewayTransportIssue']]){
      const reached=f.holdNext(operation),posts=f.http.posts,deletes=f.http.deletes;
      const known=f.registry.retainedSessionCount;
      let browser=null,work;
      if(step==='launch'){
        // Signing off its own browser is how a user abandons a pending launch.
        const cookie=f.registry.createBrowser({principal,origin,cookie:'',authenticatedAt:now()}).setCookie.split(';',1)[0];
        browser=()=>({principal,origin,cookie,authenticatedAt:now()});
        work=f.registry.launch(browser(),selection);
      }else work=f.registry.renew(f.request(),renewed.id);
      const refused=assert.rejects(work);await reached;
      const closing=browser?f.registry.signOff(browser()):f.registry.end(f.request(),renewed.id);
      f.release();await refused;await closing;
      assert.equal(f.registry.state,'OPEN',step+' '+operation);assert.equal(f.client.state,'RUNNING');
      assert.equal(f.registry.retainedSessionCount,step==='launch'?known:known-1);
      // A gateway admission that was made is always removed again.
      if(step==='launch')assert.equal(f.http.deletes-deletes,f.http.posts-posts);
      await f.registry.authorize(f.request(),other.id);
    }
  }finally{await f.stop();}
});

timed('a slow helper holds up neither a window that connects nor the end of a session whose access is removed',async()=>{
  const f=await fixture();
  try{
    const session=await f.launch(),other=await f.launch();let ended=null;
    f.registry.ownTunnel(f.request(),other.id,{deny(){ended=now();},async close(){}});
    const reached=f.holdNext('GatewayTransportValidate');await reached;const began=now();
    await f.registry.authorize(f.request(),session.id);await f.registry.describe(f.request(),session.id);assert.ok(now()-began<20);
    f.value.policy.enabled=false;await pause(1500);assert.ok(ended-began<=1300,`${ended-began} milliseconds`);
    f.release();await pause(500);assert.equal(f.client.state,'RUNNING');assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,0);
  }finally{await f.stop();}
});

// On December 24 a window was closed after seven minutes like these. Its check
// waited behind the launches, renewals and closes of other sessions.
timed('windows stay connected while other sessions are opened and closed on a slow server',async()=>{
  const f=await fixture(30);let ended=false;const lost=[];
  try{
    const show=async id=>{
      const lease=f.registry.ownTunnel(f.request(),id,{deny(){if(!ended)lost.push(now());},async close(){}});
      const traffic=setInterval(()=>{try{lease.authorize(5000);}catch{clearInterval(traffic);}},500);
      let next=(await f.registry.describe(f.request(),id)).renewAfterMilliseconds;
      while(!ended && !lost.length){await pause(next+100);if(ended)break;next=(await f.registry.renew(f.request(),id)).renewAfterMilliseconds;}
      clearInterval(traffic);
    };
    const windows=[];for(let count=0;count<3;count++)windows.push(show((await f.launch()).id).catch(()=>{}));
    f.times.GatewayTransportIssue=2000;f.times.GatewayTransportValidate=1100;
    const until=now()+180000;let opened=0;
    while(now()<until && !lost.length){
      try{const {id}=await f.launch();opened++;await pause(2000);await f.registry.end(f.request(),id);}
      catch(error){assert.equal(error.code,'GW_GATEWAY_BUSY');await pause(1000);}
    }
    assert.deepEqual(lost,[]);assert.ok(opened>=8,`${opened} sessions opened`);assert.equal(f.registry.retainedSessionCount,3);assert.equal(f.registry.state,'OPEN');ended=true;
  }finally{ended=true;await f.stop();}
});

timed('a renewal delayed by a slow server is tried again and keeps its session',async()=>{
  const f=await fixture(30);
  try{
    const began=now(),first=await f.launch(),second=await f.launch();
    await pause(Math.max(0,10300-(now()-began)));
    // One slow renewal leaves too little time for the next one in the queue.
    f.times.GatewayTransportIssue=2500;f.times.GatewayTransportValidate=1200;
    const slow=f.registry.renew(f.request(),first.id),late=f.registry.renew(f.request(),second.id);
    const waited=now(),answer=await late;
    assert.equal(answer.renewAfterMilliseconds,250);assert.ok(now()-waited<6000);
    f.times.GatewayTransportIssue=200;f.times.GatewayTransportValidate=100;
    assert.ok((await slow).renewAfterMilliseconds>250);
    let renewed=answer;
    while(renewed.renewAfterMilliseconds===250){await pause(350);renewed=await f.registry.renew(f.request(),second.id);}
    assert.ok(renewed.renewAfterMilliseconds>250);
    assert.equal(f.client.state,'RUNNING');assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,2);
    for(const id of [first.id,second.id])await f.registry.authorize(f.request(),id);
  }finally{await f.stop();}
});

timed('five sessions stay connected when the server stalls for four seconds during a renewal',async()=>{
  const f=await fixture(30);let ended=false;
  try{
    f.times.GatewayTransportIssue=200;f.times.GatewayTransportValidate=150;
    const began=now(),windows=[],sessions=[];
    const show=async id=>{
      let next=(await f.registry.describe(f.request(),id)).renewAfterMilliseconds;
      while(!ended){await pause(next+20);if(ended)return;next=(await f.registry.renew(f.request(),id)).renewAfterMilliseconds;}
    };
    for(let i=0;i<5;i++){const {id}=await f.launch();sessions.push(id);windows.push(show(id));}
    const failed=Promise.race(windows.map(work=>work.then(()=>new Promise(()=>{}))));
    await f.holdNext('GatewayTransportIssue');await pause(4200);f.release();
    // By now a session that could not be renewed would have been closed.
    await Promise.race([failed,pause(20500-(now()-began))]);ended=true;
    assert.equal(f.client.state,'RUNNING');assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,5);
    for(const id of sessions)await f.registry.authorize(f.request(),id);
  }finally{ended=true;await f.stop();}
});

timed('a renewal that never fits closes its own session cleanly and leaves the others connected',async()=>{
  const f=await fixture();
  try{
    const session=await f.launch(),other=await f.launch(),began=now();
    await pause(3500);await f.registry.renew(f.request(),other.id);
    await pause(Math.max(0,5600-(now()-began)));
    await assert.rejects(f.registry.renew(f.request(),session.id));await pause(300);
    assert.equal(f.client.state,'RUNNING');assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,1);
    assert.equal(f.http.deletes,1);await f.registry.authorize(f.request(),other.id);
  }finally{await f.stop();}
});

timed('a slow launch does not keep refusing later launches',async()=>{
  const f=await fixture(60);
  try{
    f.times.GatewayTransportIssue=3000;const slow=await f.launch();await f.registry.end(f.request(),slow.id);
    f.times.GatewayTransportIssue=0;await pause(10100);
    const next=await f.launch();await f.registry.authorize(f.request(),next.id);
    assert.equal(f.client.state,'RUNNING');assert.equal(f.registry.retainedSessionCount,1);
  }finally{await f.stop();}
});

timed('sixty-four sessions with the shortest grants all stay connected',async()=>{
  const f=await fixture();let ended=false;
  try{
    f.times.GatewayTransportIssue=f.times.GatewayTransportValidate=1;
    // Each window renews when its last answer said so.
    const windows=[];
    const show=async id=>{
      let next=(await f.registry.describe(f.request(),id)).renewAfterMilliseconds;
      while(!ended){await pause(next+20);if(ended)return;next=(await f.registry.renew(f.request(),id)).renewAfterMilliseconds;}
    };
    for(let i=0;i<64;i++)windows.push(show((await f.launch()).id));
    const failed=Promise.race(windows.map(work=>work.then(()=>new Promise(()=>{}))));
    await Promise.race([failed,pause(22000)]);
    assert.equal(f.client.state,'RUNNING');assert.equal(f.registry.state,'OPEN');assert.equal(f.registry.retainedSessionCount,64);
  }finally{ended=true;await f.stop();}
});
