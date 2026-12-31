// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {Duplex} from 'node:stream';
import {createGatewayNativeClient as actualGatewayNativeClient} from '../src/gateway-native-client.mjs';
import {fakeGatewayOwnerOptions} from './fixtures/gateway-owner-options.mjs';
const nativeFixtures=new WeakMap();
const createGatewayNativeClient=(build,options)=>{
  if(!options?.call)return actualGatewayNativeClient(build,options);
  const fixture=fakeGatewayOwnerOptions(build,options.call);
  const client=actualGatewayNativeClient(build,{...options,call:fixture.call,lifetime:fixture.lifetime});nativeFixtures.set(client,fixture.controls);return client;
};
import {createLocalGatewayTransport} from '../src/gateway-local-http.mjs';
import {log} from '../src/log.mjs';
const build={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),manifestSha256:'c'.repeat(64)};
const plan={user:'TEST\\user',cluster:'cluster',vm:'vm',target:'10.20.30.40',certificate:'sha256:'+'ab:'.repeat(31)+'ab',ttl:30,copy:false,paste:false,print:false,drive:false,audio:false,microphone:false};
const grant=()=>({grantId:'33333333-3333-4333-8333-333333333333',installationId:'44444444-4444-4444-8444-444444444444',
  sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,bundleSha256:build.manifestSha256,workerSession:'d'.repeat(64),
  keyGeneration:'55555555-5555-4555-8555-555555555555',webCertificateSha256:'e'.repeat(64),webAdmission:'f'.repeat(64),encryptedToken:Buffer.alloc(48,3).toString('base64')});
test('issue and renewal accept only a finite uncoerced remaining original transport budget',async()=>{
  const f=fixture();await f.ready();
  for(const value of [NaN,Infinity,-1,0,99,8001,'5000',null])await assert.rejects(f.client.issue(plan,f.policy,value));
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,0);
  const handle=await f.client.issue(plan,f.policy,2000);assert.ok(f.calls.filter(value=>value.operation==='GatewayTransportIssue').every(value=>value.limits.timeoutMs===30000));
  f.advance(15000);
  for(const value of [NaN,Infinity,-1,0,99,60001,'5000',null])await assert.rejects(f.client.renew(handle,value));
  await f.client.renew(handle,2000);assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,2);
  assert.equal(f.client.state,'RUNNING');
});
test('slow launch phases can share eight seconds, and no helper request is cut off with them',async()=>{
  const f=fixture();await f.ready();
  f.options.reply=(operation,result)=>{
    if(operation==='GatewayTransportIssue')f.advance(3000);
    if(operation==='GatewayTransportValidate')f.advance(6000);
    return {ok:true,result};
  };
  const handle=await f.client.issue(plan,f.policy,8000);
  assert.ok(handle);assert.equal(f.http[0].posts,1);
  const calls=f.calls.filter(value=>value.operation.startsWith('GatewayTransport'));
  assert.deepEqual(calls.map(value=>value.operation),['GatewayTransportIssue','GatewayTransportValidate']);
  assert.ok(calls.every(value=>value.limits.timeoutMs===30000));
});
function fixture(){
  let clock=0,issue=0;const calls=[],http=[],tunnels=[];
  const options={reply:null,fail:null,cleanupFail:0,postFail:false,deleteFail:false};
  const call=async(service,operation,payload,limits)=>{
    calls.push({service,operation,payload,limits});
    if(options.fail===operation)throw new Error('SYNTHETIC_PRIVATE_DO_NOT_EXPOSE');
    let result;
    if(operation==='GatewayTransportIssue'){
      result=grant();result.grantId='33333333-3333-4333-8333-'+(++issue).toString(16).padStart(12,'0');
    }else result={[operation==='GatewayTransportValidate'?'validated':operation==='GatewayRuntimeRecover'?'closed':operation==='GatewayRuntimeStop'?'stopped':operation==='GatewayRuntimeRemove'?'removed':'retained']:true};
    return options.reply?.(operation,result)??{ok:true,result};
  };
  const transport=(receipt,settings)=>{
    const owner={receipt,settings,posts:0,deletes:0,cleanups:0,
      async issue(remaining,originalFence){assert.equal(typeof originalFence,'function');originalFence();if(options.beforePost)await options.beforePost(remaining);await settings.authorize(5000);owner.posts++;if(options.postFail)throw new Error('PRIVATE_POST_UNKNOWN');if(options.afterPost)await options.afterPost();return {authToken:'PRIVATE_HTTP_TOKEN'};},
      async revoke(){owner.deletes++;await settings.authorizeCleanup(5000);if(options.deleteFail)throw new Error('PRIVATE_DELETE_UNKNOWN');},
      recoverManagedCleanup(){owner.cleanups++;if(options.cleanupFail-- >0)throw new Error('PRIVATE_CLOSE_UNKNOWN');},
    };http.push(owner);return owner;
  };
  const websocketTransport=(receipt,settings)=>{
    const owner={receipt,settings,denies:0,closes:0,connects:0,
      deny(){owner.denies++;},async close(){owner.closes++;if(options.tunnelCloseFail-- >0)throw new Error('PRIVATE_TUNNEL_CLOSE');},
      async connect(){owner.connects++;await settings.authorize(5000);settings.assertForward();},
    };tunnels.push(owner);return owner;
  };
  const client=createGatewayNativeClient(build,{call,transport,websocketTransport,now:()=>options.onNow?options.onNow(clock):clock});
  return {client,calls,http,tunnels,options,lose:()=>nativeFixtures.get(client).loss(),advance:value=>{clock=value;},async ready(){await client.open();await client.start();},policy:async()=>{},
    // Both regular checks: the access of this session, and the gateway.
    async check(handle){await client.validate(handle);await client.checkGateway();}};
}
test('validation failures identify the fixed policy or IPC stage without private error or grant contents',async()=>{
  const original=log.warn,calls=[];log.warn=(...args)=>calls.push(args);
  try{
    for(const failure of ['policy','ipc']){
      const f=fixture();await f.ready();let rejectPolicy=false;
      const handle=await f.client.issue(plan,async()=>{if(rejectPolicy)throw new Error('PRIVATE_POLICY_CREDENTIAL');});
      calls.length=0;
      if(failure==='policy')rejectPolicy=true;else{f.options.fail='GatewayTransportValidate';f.advance(1000);}
      await assert.rejects(f.check(handle),{code:'GW_NATIVE_CLIENT_REJECTED'});
      assert.ok(calls.some(args=>args[0]==='GW_TRANSPORT_FAILURE' && args[1]===`native-validation-${failure}`));
      assert.ok(calls.every(args=>args.length===2 && args[0]==='GW_TRANSPORT_FAILURE' && /^[a-z-]+$/.test(args[1])));
      assert.ok(!JSON.stringify(calls).includes('PRIVATE'));
      f.options.fail=null;await f.client.recoverAndClose();
    }
  }finally{log.warn=original;}
});
test('original issue deadline prevents a late admission effect and late final publication without poisoning later cleanup budgets',async()=>{
  for(const stage of ['before','after']){
    const f=fixture();await f.ready();
    if(stage==='before')f.options.beforePost=async remaining=>{assert.equal(remaining,2000);f.advance(2000);};
    else f.options.afterPost=async()=>f.advance(2000);
    await assert.rejects(f.client.issue(plan,f.policy,2000));
    // One that is late but signed in is signed out again. Only this launch fails.
    assert.equal(f.client.state,stage==='before'?'HOLD':'RUNNING');assert.equal(f.http[0].deletes,stage==='before'?0:1);
    assert.equal(f.http[0].posts,stage==='before'?0:1);await f.client.recoverAndClose();
  }
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy,2000);
  f.advance(3000);await f.client.validate(handle);await f.client.end(handle);assert.equal(f.http[0].deletes,1);
});
test('final issue publication checks the original deadline after every other fallible clock fact',async()=>{
  const f=fixture();await f.ready();let armed=false,reads=0;
  f.options.afterPost=async()=>{armed=true;};f.options.onNow=clock=>armed && ++reads>=2?2000:clock;
  await assert.rejects(f.client.issue(plan,f.policy,2000));assert.equal(f.client.state,'RUNNING');assert.equal(f.http[0].posts,1);assert.equal(f.http[0].deletes,1);
  f.options.onNow=null;f.advance(2000);await f.client.recoverAndClose();
});
const tunnelCallbacks=()=>({async authorize(){},assertForward(){},assertFresh(){},clock:()=>0,onMessage(){},onFailure(){}});
test('private websocket creation binds the retained web token native grant and exact native connection title without another POST',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy),before=f.calls.length;
  const owner=f.client.createWebSocket(handle,tunnelCallbacks());assert.equal(owner,f.tunnels[0]);assert.equal(owner.connects,0);assert.equal(f.calls.length,before);
  assert.equal(owner.settings.authToken,'PRIVATE_HTTP_TOKEN');assert.equal(owner.settings.connectionId,'HyperWatch - cluster - vm');
  assert.equal(owner.receipt.sourceCommit,build.sourceCommit);await owner.connect();assert.equal(owner.connects,1);assert.equal(f.http[0].posts,1);
  await f.client.end(handle);assert.equal(owner.denies,1);assert.equal(owner.closes,1);assert.equal(f.http[0].deletes,1);
});
test('native title truncation drops a split high surrogate and preserves empty-cluster naming',async()=>{
  for(const selected of [{...plan,cluster:''},{...plan,cluster:'x'.repeat(166)+'😀'}]){
    const f=fixture();await f.ready();const handle=await f.client.issue(selected,f.policy),owner=f.client.createWebSocket(handle,tunnelCallbacks());
    assert.ok(owner.settings.connectionId.isWellFormed());assert.ok(owner.settings.connectionId.length<=180);
    assert.equal(owner.settings.connectionId,selected.cluster?'HyperWatch - '+'x'.repeat(166):'HyperWatch - vm');await f.client.end(handle);
  }
});
test('foreign handles injected tunnel options and excess retained owners cannot choose token endpoint or native receipt',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);
  assert.throws(()=>f.client.createWebSocket({},tunnelCallbacks()));
  for(const callbacks of [null,{}, {...tunnelCallbacks(),url:'https://evil.test'}, {...tunnelCallbacks(),authToken:'foreign'}, {...tunnelCallbacks(),assertForward:true}])assert.throws(()=>f.client.createWebSocket(handle,callbacks));
  f.client.createWebSocket(handle,tunnelCallbacks());f.client.createWebSocket(handle,tunnelCallbacks());
  assert.throws(()=>f.client.createWebSocket(handle,tunnelCallbacks()));assert.equal(f.tunnels.length,2);await f.client.end(handle);
});
test('tunnel cleanup failure retains exact resources before token revocation and explicit recovery retries only owned cleanup',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy),owner=f.client.createWebSocket(handle,tunnelCallbacks());
  f.options.tunnelCloseFail=1;await assert.rejects(f.client.end(handle));assert.equal(f.client.state,'HOLD');assert.equal(f.http[0].deletes,0);assert.equal(owner.closes,1);
  await f.client.recoverAndClose();assert.equal(owner.closes,2);assert.equal(f.http[0].cleanups,1);assert.equal(f.client.state,'CLOSED');
});
test('shared native stop and recovery latch all retained tunnels before submitting the global native request',async()=>{
  for(const operation of ['GatewayRuntimeStop','GatewayRuntimeRecover']){
    const f=fixture();await f.ready();const owners=[];
    for(let i=0;i<2;i++){const handle=await f.client.issue(plan,f.policy);owners.push(f.client.createWebSocket(handle,tunnelCallbacks()));}
    f.options.reply=(actual,result)=>{if(actual===operation)assert.ok(owners.every(owner=>owner.denies===1));return {ok:true,result};};
    if(operation==='GatewayRuntimeStop')await f.client.stop();else await f.client.recoverAndClose();
    assert.ok(owners.every(owner=>owner.closes===1));assert.equal(f.http.length,2);assert.ok(f.http.every(owner=>owner.posts===1));
  }
});
test('the same retained websocket owner follows a renewed native grant without another HTTP admission',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy),owner=f.client.createWebSocket(handle,tunnelCallbacks()),old=owner.receipt.grantId;
  f.advance(15000);await f.client.renew(handle);await owner.connect();
  assert.notEqual(f.calls.filter(value=>value.operation==='GatewayTransportValidate').at(-1).payload.grantId,old);
  assert.equal(f.http[0].posts,1);assert.equal(f.tunnels.length,1);await f.client.end(handle);
});
test('websocket data is authorized from the session verification without a helper call per message (HW-22)',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy),owner=f.client.createWebSocket(handle,tunnelCallbacks());
  const before=f.calls.length;
  for(let i=0;i<50;i++)await owner.settings.authorize(5000);
  assert.equal(f.calls.length,before);
  // The regular checks refresh verification; data passes while they are recent.
  f.advance(9000);await owner.settings.authorize(5000);await f.check(handle);f.advance(18000);await owner.settings.authorize(5000);
  assert.equal(f.client.state,'RUNNING');await f.client.end(handle);
});
test('stale session verification denies relayed data with a fixed reason and makes no helper call',async()=>{
  const original=log.warn,lines=[];log.warn=(...args)=>lines.push(args);
  try{
    const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy),owner=f.client.createWebSocket(handle,tunnelCallbacks());
    const before=f.calls.length;f.advance(10000);
    await assert.rejects(owner.settings.authorize(5000));assert.equal(f.calls.length,before);
    assert.ok(lines.some(args=>args[0]==='GW_TRANSPORT_FAILURE' && args[1]==='native-validation-stale'));
    await f.check(handle);await owner.settings.authorize(5000);await f.client.end(handle);
  }finally{log.warn=original;}
});
test('websocket authorization after verified global recovery cannot resume forwarding',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy),owner=f.client.createWebSocket(handle,tunnelCallbacks());
  await owner.connect();await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');assert.equal(owner.closes,1);
  const nativeCalls=f.calls.length;await assert.rejects(owner.connect());await assert.rejects(owner.settings.authorize(5000));assert.equal(f.calls.length,nativeCalls);
});
test('private coordinator is inert until explicit lifecycle and never serializes private grant material',async()=>{
  const f=fixture();assert.equal(f.calls.length,0);assert.equal(f.client.state,'NEW');await f.ready();
  const handle=await f.client.issue(plan,f.policy);assert.equal(JSON.stringify(handle),'{}');assert.ok(Object.isFrozen(handle));
  assert.deepEqual(Object.keys(handle),[]);assert.equal(f.http[0].posts,1);assert.equal(f.http[0].settings.expectedUsername,plan.user);
  await f.client.validate(handle);await f.client.end(handle);assert.equal(f.http[0].deletes,1);
  await assert.rejects(f.client.validate(handle));await f.client.end(handle);
  assert.equal(f.http[0].deletes,1);assert.ok(f.calls.every(x=>x.service==='helper'));
});

test('Core sends its frozen source identity before any open or installation and source denial prevents start',async()=>{
  for(const operation of ['GatewayRuntimeOpen','GatewayRuntimeInstall']){
    const f=fixture();f.options.fail=operation;
    await assert.rejects(operation==='GatewayRuntimeOpen'?f.client.open():f.client.install());
    // A busy server needs far more than five seconds for either one.
    assert.ok(f.calls[0].limits.timeoutMs>600000,operation);
    assert.deepEqual(f.calls[0].payload,operation==='GatewayRuntimeOpen'
      ?{sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:'1'.repeat(64)}
      :{manifestSha256:build.manifestSha256,sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:'1'.repeat(64)});
    await assert.rejects(f.client.start());assert.equal(f.calls.filter(value=>value.operation==='GatewayRuntimeStart').length,0);
    assert.equal(f.client.state,'HOLD');
  }
});
test('malformed source bindings and finite plans deny before a private request',async()=>{
  for(const value of [null,{}, {...build,sourceCommit:'a'.repeat(39)}, {...build,sourceTree:'B'.repeat(40)}, {...build,manifestSha256:'c'.repeat(63)}, {...build,unexpected:true}]){
    assert.throws(()=>createGatewayNativeClient(value));
  }
  const f=fixture();await f.ready();const before=f.calls.length;
  for(const value of [null,{}, {...plan,user:' user'}, {...plan,user:'x\n'}, {...plan,user:'\ud800'}, {...plan,copy:'false'}, {...plan,ttl:'30'}, {...plan,ttl:121}, {...plan,url:'http://foreign'}, {...plan,target:'host/path'}]){
    await assert.rejects(f.client.issue(value,f.policy));
  }
  assert.equal(f.calls.length,before);assert.equal(f.http.length,0);
});
test('policy denial before native issuance retains no native or HTTP attempt',async()=>{
  const f=fixture();await f.ready();await assert.rejects(f.client.issue(plan,async()=>{throw new Error('PRIVATE_POLICY');}),{code:'GW_NATIVE_CLIENT_REJECTED'});
  assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,0);assert.equal(f.http.length,0);assert.equal(f.client.state,'RUNNING');
});
test('missing mismatched stale or malformed private grant responses require retained recovery before any HTTP POST',async()=>{
  const mutations=[value=>{delete value.sourceTree;},value=>{value.sourceCommit='0'.repeat(40);},value=>{value.bundleSha256='0'.repeat(64);},
    value=>{value.webCertificateSha256='E'.repeat(64);},value=>{value.grantId+='\n';},value=>{value.workerSession='';},
    value=>{value.keyGeneration='not-id';},value=>{value.encryptedToken='bad';},value=>{value.extra='private';}];
  for(const mutate of mutations){
    const f=fixture();await f.ready();f.options.reply=(operation,result)=>{if(operation==='GatewayTransportIssue')mutate(result);return {ok:true,result};};
    await assert.rejects(f.client.issue(plan,f.policy),{code:'GW_NATIVE_CLIENT_REJECTED'});assert.equal(f.client.state,'HOLD');assert.equal(f.http.length,0);
    await assert.rejects(f.client.issue(plan,f.policy));assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,1);
    await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');
  }
});
test('worker generation and certificate changes cannot join an existing private client lifetime',async()=>{
  for(const field of ['installationId','workerSession','keyGeneration','webCertificateSha256']){
    const f=fixture();await f.ready();await f.client.issue(plan,f.policy);
    f.options.reply=(operation,result)=>{if(operation==='GatewayTransportIssue')result[field]=field==='workerSession'||field==='webCertificateSha256'?'0'.repeat(64):'99999999-9999-4999-8999-999999999999';return {ok:true,result};};
    await assert.rejects(f.client.issue(plan,f.policy));assert.equal(f.http.length,1);assert.equal(f.client.state,'HOLD');
    await f.client.recoverAndClose();assert.equal(f.http[0].cleanups,1);
  }
});
test('duplicate native opaque grant IDs cannot substitute for a second retained issuance',async()=>{
  const f=fixture();await f.ready();await f.client.issue(plan,f.policy);
  f.options.reply=(operation,result)=>{if(operation==='GatewayTransportIssue')result.grantId=f.http[0].receipt.grantId;return {ok:true,result};};
  await assert.rejects(f.client.issue(plan,f.policy));assert.equal(f.http.length,1);assert.equal(f.client.state,'HOLD');
});
test('foreign fabricated and other-client handles never validate or revoke a retained native context',async()=>{
  const f=fixture(),other=fixture();await f.ready();await other.ready();const handle=await other.client.issue(plan,other.policy);
  const before=f.calls.length;
  for(const foreign of [handle,{},Object.freeze({}),null,'33333333-3333-4333-8333-333333333333']){
    await assert.rejects(f.client.validate(foreign));await assert.rejects(f.client.end(foreign));
  }
  assert.equal(f.calls.length,before);
});
test('a backward clock and an expired grant deny a check',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);
  f.advance(-1);await assert.rejects(f.client.validate(handle));assert.equal(f.http[0].posts,1);
  f.advance(30000);await assert.rejects(f.client.validate(handle));
});
test('lost native response and uncertain HTTP admission cannot issue twice or become ready',async()=>{
  for(const native of [false,true]){
    const f=fixture();await f.ready();if(native)f.options.fail='GatewayTransportIssue';else f.options.postFail=true;
    await assert.rejects(f.client.issue(plan,f.policy),{code:'GW_NATIVE_CLIENT_REJECTED'});assert.equal(f.client.state,'HOLD');
    await assert.rejects(f.client.issue(plan,f.policy));assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,1);
    await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');
  }
});
test('revocation after policy loss uses only the held native cleanup grant; uncertainty requires worker cleanup',async()=>{
  const f=fixture();await f.ready();let permitted=true;
  const handle=await f.client.issue(plan,async()=>{if(!permitted)throw new Error('POLICY_REVOKED');});
  permitted=false;f.options.deleteFail=true;
  await assert.rejects(f.client.end(handle));assert.equal(f.http[0].deletes,1);assert.equal(f.client.state,'HOLD');
  await assert.rejects(f.client.end(handle));assert.equal(f.http[0].deletes,1);
  await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');assert.equal(f.http[0].cleanups,1);
});
test('failed managed cleanup after actual native recovery retains each exact owner for explicit retry',async()=>{
  const f=fixture();await f.ready();await f.client.issue(plan,f.policy);const held=f.http[0];f.options.cleanupFail=2;
  for(let attempt=0;attempt<2;attempt++){await assert.rejects(f.client.recoverAndClose());assert.equal(f.client.state,'HOLD');assert.equal(f.http[0],held);}
  await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');assert.equal(held.cleanups,3);
  assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,1);
});
test('native stop must return exact definitive proof before invalidating session handles',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);
  f.options.reply=(operation,result)=>operation==='GatewayRuntimeStop'?{ok:true,result:{stopped:'true'}}:{ok:true,result};
  await assert.rejects(f.client.stop());assert.equal(f.client.state,'HOLD');assert.equal(f.http[0].cleanups,0);
  await assert.rejects(f.client.validate(handle));await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');
});

test('verified stop invalidates old handles before a new worker binding can be accepted',async()=>{
  const f=fixture();await f.ready();const old=await f.client.issue(plan,f.policy);
  await f.client.stop();assert.equal(f.client.state,'STOPPED');await assert.rejects(f.client.validate(old));
  await f.client.end(old);assert.equal(f.http[0].deletes,0);assert.equal(f.http[0].cleanups,1);
  await f.client.start();f.options.reply=(operation,result)=>{if(operation==='GatewayTransportIssue')result.workerSession='0'.repeat(64);return {ok:true,result};};
  const current=await f.client.issue(plan,f.policy);assert.notEqual(current,old);await f.client.validate(current);await assert.rejects(f.client.validate(old));
});

test('private errors from current policy or IPC never escape a validation failure',async()=>{
  const f=fixture();await f.ready();let fault=false;
  const handle=await f.client.issue(plan,async()=>{if(fault)throw new Error('SYNTHETIC_PRIVATE_DO_NOT_EXPOSE');});
  fault=true;await assert.rejects(f.client.validate(handle),error=>error.code==='GW_NATIVE_CLIENT_REJECTED' && !error.message.includes('PRIVATE'));
});

// The gateway end of a connection. It answers one sign-in or sign-out request.
class GatewaySocket extends Duplex {
  constructor(leaf){super();this.leaf=leaf;this.bytes=Buffer.alloc(0);this.sent=false;this.remoteAddress='127.0.0.1';}
  _read(){}
  _write(bytes,encoding,done){
    this.bytes=Buffer.concat([this.bytes,bytes]);done();
    const index=this.bytes.indexOf('\r\n\r\n');if(this.sent || index<0)return;
    const size=Number(/Content-Length: (\d+)/i.exec(this.bytes.toString())?.[1]??0);if(this.bytes.length<index+4+size)return;
    this.sent=true;
    const remove=this.bytes.subarray(0,6).toString()==='DELETE';
    const body=remove?'':JSON.stringify({authToken:'SYNTHETIC_CORE_PRIVATE_TOKEN',username:plan.user,dataSource:'json'});
    queueMicrotask(()=>this.push(Buffer.from(`HTTP/1.1 ${remove?204:200} OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: keep-alive\r\n\r\n${body}`)));
  }
  setKeepAlive(){return this;}setTimeout(){return this;}ref(){return this;}unref(){return this;}
  getProtocol(){return 'TLSv1.3';}getPeerCertificate(){return {raw:this.leaf};}
}
test('actual HTTP serializer and exact pinned fake TLS compose with opaque native grants and policy revalidation',async()=>{
  const leaf=Buffer.from('SYNTHETIC_NOT_A_CERTIFICATE');const pin=crypto.createHash('sha256').update(leaf).digest('hex');
  const native=[],sockets=[];let permitted=true;
  const client=createGatewayNativeClient(build,{
    call:async(service,operation,payload,limits)=>{
      native.push({operation,payload,limits});
      if(operation==='GatewayTransportIssue')return {ok:true,result:{...grant(),webCertificateSha256:pin}};
      return {ok:true,result:{[operation==='GatewayTransportValidate'?'validated':operation==='GatewayRuntimeRecover'?'closed':'retained']:true}};
    },
    transport:(value,options)=>createLocalGatewayTransport(value,options,{connect:()=>{
      const socket=new GatewaySocket(leaf);sockets.push(socket);queueMicrotask(()=>socket.emit('secureConnect'));return socket;
    }}),
  });
  await client.open();await client.start();const handle=await client.issue(plan,async()=>{if(!permitted)throw new Error('REVOKED');});
  assert.equal(JSON.stringify(handle),'{}');assert.equal(sockets.length,1);assert.ok(sockets[0].destroyed);
  assert.match(sockets[0].bytes.toString(),/^POST \/guacamole\/api\/tokens HTTP\/1.1/);
  assert.equal(native.filter(x=>x.operation==='GatewayTransportIssue').length,1);
  assert.equal(native.filter(x=>x.operation==='GatewayTransportValidate').length,3);
  assert.ok(native.filter(x=>x.operation==='GatewayTransportValidate').every(x=>Object.keys(x.payload).join(',')==='grantId,owner' && x.payload.owner.helperEpoch==='2'.repeat(64) && x.limits.timeoutMs<=30000));
  permitted=false;await assert.rejects(client.validate(handle));await client.end(handle);
  assert.equal(sockets.length,2);assert.match(sockets[1].bytes.toString(),/^DELETE \/guacamole\/api\/tokens\/SYNTHETIC_CORE_PRIVATE_TOKEN HTTP\/1.1/);
  assert.ok(sockets[1].destroyed);assert.equal(client.state,'RUNNING');
});

test('concurrent forward and lifecycle calls cannot duplicate an in-flight native issue',async()=>{
  const f=fixture();await f.ready();let release,first=true;
  const pending=f.client.issue(plan,async()=>{if(first){first=false;await new Promise(resolve=>{release=resolve;});}});
  await assert.rejects(f.client.issue(plan,f.policy));await assert.rejects(f.client.stop());
  release();
  const handle=await pending;assert.equal(JSON.stringify(handle),'{}');assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,1);
});

test('capacity counts live retained effects and releases only definitively closed entries',async()=>{
  const f=fixture();await f.ready();const handles=[];
  for(let index=0;index<256;index++)handles.push(await f.client.issue(plan,f.policy));
  await assert.rejects(f.client.issue(plan,f.policy));assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,256);
  await f.client.end(handles[0]);await assert.rejects(f.client.issue(plan,f.policy));
  assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,256);
  // Closing HTTP does not prove the helper pruned the native grant. Wait its
  // original TTL plus the conservative original IPC window before reuse.
  f.advance(35000);const replacement=await f.client.issue(plan,f.policy);await f.client.validate(replacement);
  await assert.rejects(f.client.validate(handles[0]));assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,257);
  await f.client.stop();assert.equal(f.client.state,'STOPPED');assert.ok(f.http.every((owner,index)=>owner.cleanups===(index===0?0:1)));
  await f.client.start();const fresh=await f.client.issue(plan,f.policy);await f.client.validate(fresh);
});

test('explicit renewal replaces only native authority while the single HTTP admission remains owned',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);
  const old=f.http[0].receipt.grantId;f.advance(15000);await f.client.renew(handle);await f.client.validate(handle);
  const issues=f.calls.filter(x=>x.operation==='GatewayTransportIssue');assert.equal(issues.length,2);assert.equal(f.http.length,1);assert.equal(f.http[0].posts,1);
  const fresh=f.calls.filter(x=>x.operation==='GatewayTransportValidate').at(-1).payload.grantId;assert.notEqual(fresh,old);
  await f.client.end(handle);assert.equal(f.http[0].deletes,1);assert.equal(f.http[0].posts,1);
});

test('renewal rate and original expiry deny before a new native mint without changing a healthy runtime',async()=>{
  for(const age of [0,9999,30000]){
    const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(age);
    await assert.rejects(f.client.renew(handle));assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,1);
    assert.equal(f.client.state,'RUNNING');assert.equal(f.http[0].posts,1);
  }
});

test('renewal age begins before the native call and is never extended by its reply latency',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(15000);
  f.options.reply=(operation,result)=>{if(operation==='GatewayTransportIssue')f.advance(19000);return {ok:true,result};};
  await f.client.renew(handle);f.advance(134999);await f.client.validate(handle);
  f.advance(135000);await assert.rejects(f.client.validate(handle));assert.equal(f.http[0].posts,1);
});

test('each renewal source runtime and admission field is bound before an old session can advance',async()=>{
  for(const field of ['sourceCommit','sourceTree','bundleSha256','installationId','workerSession','keyGeneration','webCertificateSha256','webAdmission','grantId']){
    const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(15000);
    f.options.reply=(operation,result)=>{
      if(operation==='GatewayTransportIssue')result[field]=field==='grantId'?f.http[0].receipt.grantId:field.endsWith('Id')||field==='keyGeneration'?'99999999-9999-4999-8999-999999999999':'0'.repeat(field==='sourceCommit'||field==='sourceTree'?40:64);
      return {ok:true,result};
    };
    await assert.rejects(f.client.renew(handle));assert.equal(f.client.state,'HOLD');assert.equal(f.http[0].posts,1);assert.equal(f.http.length,1);
    await assert.rejects(f.client.renew(handle));assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,2);
    await f.client.recoverAndClose();assert.equal(f.http[0].cleanups,1);
  }
});

test('a renewal that is late at any native or policy await fails alone, because its new grant is known and unused',async()=>{
  for(const boundary of ['policy-before','native-issue','native-validation','policy-after']){
    for(const expiredOld of [false,true]){
      const f=fixture();await f.ready();let armed=false,policyCount=0;
      const handle=await f.client.issue(plan,async()=>{
        if(armed && ++policyCount===(boundary==='policy-before'?1:2) && boundary.startsWith('policy'))f.advance(expiredOld?30000:20000);
      });
      f.advance(expiredOld?28000:15000);armed=true;
      f.options.reply=(operation,result)=>{
        if((boundary==='native-issue' && operation==='GatewayTransportIssue') || (boundary==='native-validation' && operation==='GatewayTransportValidate'))f.advance(expiredOld?30000:19900);
        return {ok:true,result};
      };
      await assert.rejects(f.client.renew(handle,4800));assert.equal(f.http[0].posts,1);
      assert.equal(f.client.state,'RUNNING');assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,boundary==='policy-before'?1:2);
      if(!expiredOld)await f.client.end(handle);await f.client.recoverAndClose();
    }
  }
});

test('lost renewal reply cannot be replayed and retains the original owned HTTP session for cleanup',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(15000);f.options.fail='GatewayTransportIssue';
  await assert.rejects(f.client.renew(handle));await assert.rejects(f.client.renew(handle));
  assert.equal(f.client.state,'HOLD');assert.equal(f.calls.filter(x=>x.operation==='GatewayTransportIssue').length,2);assert.equal(f.http[0].posts,1);
  await f.client.recoverAndClose();assert.equal(f.http[0].cleanups,1);
});

test('renewal excludes concurrent mutations',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(15000);
  let releaseRenewal;
  f.options.reply=(operation,result)=>operation==='GatewayTransportIssue'
    ?new Promise(resolve=>{releaseRenewal=()=>resolve({ok:true,result});}):{ok:true,result};
  const renewing=f.client.renew(handle);await new Promise(resolve=>setImmediate(resolve));
  await assert.rejects(f.client.renew(handle));await assert.rejects(f.client.end(handle));await assert.rejects(f.client.stop());await assert.rejects(f.client.recoverAndClose());
  releaseRenewal();await renewing;assert.equal(f.client.state,'RUNNING');assert.equal(f.http[0].posts,1);
});

test('final renewal publication rejects its original deadline before replacing either retained receipt',async()=>{
  const f=fixture();await f.ready();let armed=false,renewing=false,policies=0,reads=0;
  const handle=await f.client.issue(plan,async()=>{if(renewing && ++policies===2)armed=true;});
  f.advance(15000);renewing=true;
  f.options.onNow=current=>armed && ++reads>=3?20000:current;
  await assert.rejects(f.client.renew(handle));assert.equal(f.client.state,'RUNNING');
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,2);assert.equal(f.http[0].posts,1);
  // The session keeps its grant, and can still be closed with it.
  f.options.onNow=null;f.advance(20000);assert.equal(f.client.renewalDelayMilliseconds(handle),0);await f.client.end(handle);await f.client.recoverAndClose();
});


test('a renewal waits for a gateway check that came first, and spares the one that comes after it',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(15000);let release;
  f.options.reply=(operation,result)=>operation==='GatewayTransportValidate' && !release?new Promise(resolve=>{release=()=>resolve({ok:true,result});}):{ok:true,result};
  f.calls.length=0;const first=f.client.checkGateway();await new Promise(resolve=>setImmediate(resolve));
  const renewal=f.client.renewCoordinated(handle,8000),second=f.client.checkGateway();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.calls.length,1);await f.client.validate(handle);release();await Promise.all([first,renewal,second]);
  assert.deepEqual(f.calls.map(value=>value.operation),['GatewayTransportValidate','GatewayTransportIssue','GatewayTransportValidate']);
  assert.notEqual(f.calls[0].payload.grantId,f.calls[2].payload.grantId);assert.equal(f.client.state,'RUNNING');
});

test('a renewal refused by policy ends instead of asking to be tried again',async()=>{
  const f=fixture();await f.ready();let allowed=true;
  const handle=await f.client.issue(plan,async()=>{if(!allowed)throw new Error('PRIVATE_POLICY');});f.advance(15000);allowed=false;
  await assert.rejects(f.client.renewCoordinated(handle),{code:'GW_NATIVE_CLIENT_REJECTED'});
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,1);assert.equal(f.client.state,'RUNNING');
  allowed=true;await f.client.end(handle);
});

test('a renewal without room for its request keeps the current grant',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(15000);
  await assert.rejects(f.client.renewCoordinated(handle,3900),{code:'GW_RENEWAL_DEFERRED'});await f.client.validate(handle);
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,1);
  // It stops while the grant is still valid for long enough to close cleanly.
  assert.equal(f.client.renewalRetryable(handle),true);f.advance(20000);assert.equal(f.client.renewalRetryable(handle),false);
  await assert.rejects(f.client.renewCoordinated(handle),{code:'GW_NATIVE_CLIENT_REJECTED'});
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,1);assert.equal(f.client.state,'RUNNING');
  await f.client.end(handle);assert.equal(f.http[0].deletes,1);assert.equal(f.client.state,'RUNNING');
});

test('actual owned websocket frames survive coordinated renewal without weakening raw epoch denial',async()=>{
  const {createLocalGatewayWebSocket}=await import('../src/gateway-local-websocket.mjs');
  const leaf=Buffer.from('SYNTHETIC_WS_LEAF_NOT_A_CERTIFICATE');
  const pin=crypto.createHash('sha256').update(leaf).digest('hex');
  let time=0,mints=0,block=false,release;const sockets=[];
  class Socket extends Duplex{
    constructor(){super();this.bytes=Buffer.alloc(0);this.sent=false;this.remoteAddress='127.0.0.1';}
    _read(){}
    _write(data,encoding,done){
      this.bytes=Buffer.concat([this.bytes,data]);done();
      if(this.sent || !this.bytes.includes(Buffer.from('\r\n\r\n')))return;
      this.sent=true;const key=/sec-websocket-key: ([^\r]+)/i.exec(this.bytes.toString())?.[1];
      const accept=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
      queueMicrotask(()=>this.push(Buffer.from(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: guacamole\r\n\r\n`)));
    }
    setKeepAlive(){return this;}setTimeout(){return this;}ref(){return this;}unref(){return this;}
    getProtocol(){return 'TLSv1.3';}getPeerCertificate(){return {raw:leaf};}
  }
  const client=createGatewayNativeClient(build,{
    now:()=>time,
    call:async(service,operation)=>{
      let result;
      if(operation==='GatewayTransportIssue')result={...grant(),grantId:'33333333-3333-4333-8333-'+(++mints).toString(16).padStart(12,'0'),webCertificateSha256:pin};
      else result={[operation==='GatewayTransportValidate'?'validated':operation==='GatewayRuntimeRecover'?'closed':'retained']:true};
      if(operation==='GatewayTransportValidate' && block){block=false;return new Promise(resolve=>{release=()=>resolve({ok:true,result});});}
      return {ok:true,result};
    },
    transport:()=>({async issue(){return {authToken:'SYNTHETIC_PRIVATE_WS_TOKEN'};},async revoke(){},recoverManagedCleanup(){}}),
    websocketTransport:(receipt,callbacks)=>createLocalGatewayWebSocket(receipt,callbacks,{now:()=>time,connect:()=>{
      const socket=new Socket();sockets.push(socket);queueMicrotask(()=>socket.emit('secureConnect'));return socket;
    }}),
  });
  await client.open();await client.start();const handle=await client.issue(plan,async()=>{});
  const owner=client.createWebSocket(handle,tunnelCallbacks());await owner.connect();time=15000;await client.validate(handle);block=true;
  // Renewal's own native proof is held; relayed frames keep flowing on the
  // current verified session without any per-frame helper validation.
  const renewal=client.renewCoordinated(handle);await new Promise(resolve=>setImmediate(resolve));
  await owner.send('3.nop;');await owner.send('3.nop;');assert.equal(mints,2);
  release();await renewal;
  assert.equal(owner.state,'OPEN');assert.equal(client.state,'RUNNING');assert.equal(sockets.length,1);
  // Without a later complete check, verification expires and data is denied.
  time=25000;await assert.rejects(owner.send('3.nop;'));assert.notEqual(owner.state,'OPEN');
  await client.recoverAndClose();assert.equal(owner.state,'CLOSED');
});


test('renewal timing is private relative metadata from the retained native epoch and rejects foreign expired or closed handles',async()=>{
  const f=fixture();await f.ready();f.advance(1000);const handle=await f.client.issue(plan,f.policy);
  assert.equal(f.client.renewalDelayMilliseconds(handle),10000);assert.throws(()=>f.client.renewalDelayMilliseconds({}));
  f.advance(10000);assert.equal(f.client.renewalDelayMilliseconds(handle),1000);
  f.advance(11000);assert.equal(f.client.renewalDelayMilliseconds(handle),0);await f.client.renewCoordinated(handle);
  // A policy lifetime of 30 seconds is for signing in. An open session has 120.
  assert.equal(f.client.renewalDelayMilliseconds(handle),40000);assert.equal(f.http.length,1);assert.equal(f.http[0].posts,1);
  await f.client.end(handle);assert.throws(()=>f.client.renewalDelayMilliseconds(handle));
  const g=fixture();await g.ready();const expired=await g.client.issue(plan,g.policy);g.advance(30000);assert.throws(()=>g.client.renewalDelayMilliseconds(expired));await g.client.recoverAndClose();
});


test('outer lifecycle final clock cannot overwrite a sealed channel loss with OPEN',async()=>{
  const identity={sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:'c'.repeat(64),helperEpoch:'d'.repeat(64)};
  let notify,armed=false,reads=0,dead=false;
  const client=actualGatewayNativeClient(build,{now:()=>{if(armed && ++reads===2){dead=true;notify();}return 0;},
    lifetime:(source,options)=>{notify=options.onLoss;return {...identity,async start(){},assertLive(){if(dead)throw Error('FAKE_DEAD');armed=true;},deny(){dead=true;notify();},async close(){}};},
    call:async(service,operation)=>({ok:true,result:{owner:identity,result:{[operation==='GatewayRuntimeRecover'?'closed':'retained']:true}}}),
  });
  await assert.rejects(client.open());assert.equal(dead,true);assert.equal(client.state,'HOLD');await client.recoverAndClose();assert.equal(client.state,'CLOSED');
});

test('a launch whose time ran out before its grant request does not reach the actual adapter',async()=>{
  const identity={sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:'c'.repeat(64),helperEpoch:'d'.repeat(64)};
  let notify,clock=0,issuedAt=null;
  const client=actualGatewayNativeClient(build,{now:()=>clock,
    lifetime:(source,options)=>{notify=options.onLoss;return {...identity,async start(){},assertLive(){},deny(){notify();},async close(){}};},
    call:async(service,operation)=>{if(operation==='GatewayTransportIssue')issuedAt=clock;return {ok:true,result:{owner:identity,result:{[operation==='GatewayRuntimeRecover'?'closed':'retained']:true}}};},
    transport:()=>{throw Error('NO_HTTP_EXPECTED');},
  });
  await client.open();await client.start();await assert.rejects(client.issue(plan,async()=>{clock=5100;}));assert.equal(issuedAt,null);assert.equal(client.state,'RUNNING');
  await client.recoverAndClose();assert.equal(client.state,'CLOSED');
});

test('final issue and renewal clocks cannot publish handles or receipts after channel loss',async()=>{
  const f=fixture();await f.ready();let armed=false,reads=0;
  f.options.afterPost=async()=>{armed=true;};f.options.onNow=clock=>{if(armed && ++reads===2)f.lose();return clock;};
  await assert.rejects(f.client.issue(plan,f.policy));assert.equal(f.client.state,'HOLD');assert.equal(f.http[0].posts,1);
  f.options.onNow=null;await f.client.recoverAndClose();
  let policies=0,renewArmed=false,renewReads=0;
  // Retain the original handle/policy. Arm on the second policy call made by
  // renewal, immediately before its final immutable receipt publication.
  const h=fixture();await h.ready();const held=await h.client.issue(plan,async()=>{if(renewArmed && ++policies===2)h.options.onNow=clock=>{if(++renewReads===3)h.lose();return clock;};});
  h.advance(15000);renewArmed=true;await assert.rejects(h.client.renew(held));assert.equal(h.client.state,'HOLD');assert.equal(h.calls.filter(call=>call.operation==='GatewayTransportIssue').length,2);assert.equal(h.http[0].posts,1);
  h.options.onNow=null;await h.client.recoverAndClose();
});

test('removal-only native client cannot start a worker or use ordinary opening to remove',async()=>{
  const f=fixture();await f.client.open();await assert.rejects(f.client.remove());assert.equal(f.calls.length,1);await f.client.recoverAndClose();
  const g=fixture();await g.client.removalOpen();assert.equal(g.client.state,'REMOVAL_OPEN');
  assert.deepEqual(g.calls[0].payload,{sourceCommit:build.sourceCommit,sourceTree:build.sourceTree,coreNonce:'1'.repeat(64)});
  await assert.rejects(g.client.start());await assert.rejects(g.client.install());await assert.rejects(g.client.issue(plan,g.policy));assert.equal(g.calls.length,1);
  await g.client.remove();assert.equal(g.client.state,'REMOVED');assert.equal(g.calls[1].operation,'GatewayRuntimeRemove');
  assert.deepEqual(g.calls[1].payload.owner,nativeFixtures.get(g.client).identity);
  await assert.rejects(g.client.remove());assert.equal(g.calls.length,2);await g.client.recoverAndClose();assert.equal(g.client.state,'CLOSED');
});

test('uncertain removal stays held and cleanup never replays unregister or falls back to install',async()=>{
  const f=fixture();await f.client.removalOpen();f.options.fail='GatewayRuntimeRemove';await assert.rejects(f.client.remove());assert.equal(f.client.state,'HOLD');
  await assert.rejects(f.client.remove());assert.equal(f.calls.filter(call=>call.operation==='GatewayRuntimeRemove').length,1);
  f.options.fail=null;await f.client.recoverAndClose();assert.equal(f.client.state,'CLOSED');assert.equal(f.calls.filter(call=>call.operation==='GatewayRuntimeInstall').length,0);
});
test('renewals that find every retained grant slot taken wait for one instead of ending their sessions',async()=>{
  const f=fixture();await f.ready();const handles=[];
  for(let count=0;count<64;count++)handles.push(await f.client.issue({...plan,ttl:120},f.policy));
  // Other sessions take the rest.
  f.advance(39000);for(let count=0;count<192;count++)await f.client.issue(plan,f.policy);
  const issued=()=>f.calls.filter(value=>value.operation==='GatewayTransportIssue').length;assert.equal(issued(),256);
  f.advance(40000);
  for(const handle of handles){await assert.rejects(f.client.renewCoordinated(handle),{code:'GW_RENEWAL_DEFERRED'});await f.client.validate(handle);}
  assert.equal(issued(),256);assert.equal(f.client.state,'RUNNING');
  f.advance(74000);for(const handle of handles)await f.client.renewCoordinated(handle);
  assert.equal(issued(),320);assert.equal(f.client.state,'RUNNING');
});
test('short grants renew later only when there are too many sessions for the grant slots',async()=>{
  const f=fixture();await f.ready();const short={...plan,ttl:10},first=await f.client.issue(short,f.policy);
  for(let count=1;count<51;count++)await f.client.issue(short,f.policy);
  assert.equal(f.client.renewalDelayMilliseconds(first),3334);
  // One more session changes the next interval, not the one already announced.
  const last=await f.client.issue(short,f.policy);
  assert.equal(f.client.renewalDelayMilliseconds(first),3334);assert.equal(f.client.renewalDelayMilliseconds(last),3750);
});
test('sixty-four sessions fit into the retained grant slots at any lifetime',async()=>{
  for(const ttl of [10,14,15,16,30,120]){
    const f=fixture();await f.ready();const handles=[];let time=0;
    for(let count=0;count<64;count++)handles.push(await f.client.issue({...plan,ttl},f.policy));
    for(let round=0;round<9;round++){
      time+=Math.max(...handles.map(handle=>f.client.renewalDelayMilliseconds(handle)));f.advance(time);
      for(const handle of handles)await f.client.renewCoordinated(handle);
    }
    assert.equal(f.client.state,'RUNNING',`${ttl} seconds`);
  }
});
test('one slow grant request does not keep other sessions from renewing once checks are quick again',async()=>{
  const f=fixture();await f.ready();const first=await f.client.issue(plan,f.policy),second=await f.client.issue(plan,f.policy);
  f.advance(10500);f.options.reply=(operation,result)=>{f.advance(operation==='GatewayTransportIssue'?14900:15200);return {ok:true,result};};
  await f.client.renewCoordinated(first,8000);f.options.reply=null;
  await f.client.renewCoordinated(second,7300);
  assert.equal(f.client.state,'RUNNING');assert.equal(f.client.renewalDelayMilliseconds(second),40000);
});
test('while the checks are slow a renewal waits for the helper to recover instead of risking every session',async()=>{
  const f=fixture();await f.ready();const first=await f.client.issue(plan,f.policy),second=await f.client.issue(plan,f.policy);
  f.advance(10500);f.options.reply=(operation,result)=>{f.advance(operation==='GatewayTransportIssue'?12500:17000);return {ok:true,result};};
  await f.client.renewCoordinated(first,8000);f.options.reply=null;
  const issued=()=>f.calls.filter(value=>value.operation==='GatewayTransportIssue').length;assert.equal(issued(),3);
  // The last check took 4.5 seconds, so 5.5 seconds are not enough.
  await assert.rejects(f.client.renewCoordinated(second,8000),{code:'GW_RENEWAL_DEFERRED'});
  assert.equal(issued(),3);assert.equal(f.client.renewalRetryable(second),true);
  f.advance(18000);await f.client.checkGateway();await f.client.renewCoordinated(second,8000);
  assert.equal(issued(),4);assert.equal(f.client.state,'RUNNING');
});
test('a launch is refused before it is sent while the helper is too slow for the checks after it',async()=>{
  const f=fixture();await f.ready();await f.client.issue(plan,f.policy);f.advance(1000);
  f.options.reply=(operation,result)=>{if(operation==='GatewayTransportValidate')f.advance(2600);return {ok:true,result};};
  await f.client.checkGateway();f.options.reply=null;
  await assert.rejects(f.client.issue(plan,f.policy,8000),{code:'GW_GATEWAY_BUSY'});
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,1);assert.equal(f.http.length,1);assert.equal(f.client.state,'RUNNING');
  f.advance(3600);await f.client.checkGateway();await f.client.issue(plan,f.policy,8000);assert.equal(f.client.state,'RUNNING');
});
test('a renewal goes on for up to a minute while the current grant is valid',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue({...plan,ttl:120},f.policy);let at=40000;f.advance(at);
  // A grant request of 25 seconds and a check of 15. The access is still checked.
  f.options.reply=async(operation,result)=>{f.advance(at+=operation==='GatewayTransportIssue'?25000:15000);await f.client.validate(handle);return {ok:true,result};};
  await f.client.renewCoordinated(handle,60000);f.options.reply=null;
  assert.equal(at,80000);assert.equal(f.client.state,'RUNNING');assert.equal(f.client.renewalDelayMilliseconds(handle),0);
  await f.client.renewCoordinated(handle,60000);assert.equal(f.client.renewalDelayMilliseconds(handle),40000);
  // It ends while there is still time to close the session.
  f.advance(at=120000);f.options.reply=async(operation,result)=>{f.advance(at+=29000);return {ok:true,result};};
  await assert.rejects(f.client.renewCoordinated(handle,60000));f.options.reply=null;assert.equal(f.client.state,'RUNNING');
  assert.equal(f.client.renewalOverdue(handle),true);await f.client.end(handle);assert.equal(f.client.state,'RUNNING');await f.client.recoverAndClose();
});
test('the access check of a session waits for nothing, and refuses as soon as access is removed',async()=>{
  const f=fixture();await f.ready();let allowed=true;const handle=await f.client.issue(plan,async()=>{if(!allowed)throw new Error('PRIVATE');});
  // The helper is busy with a check that takes seconds.
  let answer;f.options.reply=(operation,result)=>new Promise(resolve=>{answer=()=>resolve({ok:true,result});});f.advance(1000);const slow=f.client.checkGateway();
  await new Promise(resolve=>setImmediate(resolve));const sent=f.calls.length;
  await f.client.validate(handle);allowed=false;await assert.rejects(f.client.validate(handle));assert.equal(f.calls.length,sent);
  f.options.reply=null;answer();await slow;assert.equal(f.client.state,'RUNNING');
  f.advance(30000);allowed=true;await assert.rejects(f.client.validate(handle));await assert.rejects(f.client.validate({}));await f.client.recoverAndClose();
});
test('one gateway check a second covers every session, and any other answer of the helper counts too',async()=>{
  const f=fixture(),checks=()=>f.calls.filter(value=>value.operation==='GatewayTransportValidate').length;await f.ready();
  await f.client.checkGateway();assert.equal(checks(),0);
  await f.client.issue(plan,f.policy);f.advance(2000);const last=await f.client.issue(plan,f.policy);const sent=checks();
  await f.client.checkGateway();assert.equal(checks(),sent);assert.equal(f.client.gatewayCheckAge(),0);
  f.advance(3000);assert.equal(f.client.gatewayCheckAge(),1000);await Promise.all([f.client.checkGateway(),f.client.checkGateway()]);
  assert.equal(checks(),sent+1);assert.equal(f.calls.at(-1).payload.grantId,f.http[1].receipt.grantId);assert.equal(f.client.gatewayCheckAge(),0);
  await f.client.end(last);assert.equal(f.client.state,'RUNNING');await f.client.recoverAndClose();
});
test('relayed data needs both a recent access check and a recent answer of the gateway',async()=>{
  for(const only of ['validate','checkGateway','both']){
    const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);
    for(const at of [5000,9000]){f.advance(at);if(only!=='checkGateway')await f.client.validate(handle);if(only!=='validate')await f.client.checkGateway();}
    f.advance(10000);f.client.createWebSocket(handle,tunnelCallbacks());const relayed=f.tunnels[0].settings.authorize(5000);
    if(only==='both')await relayed;else await assert.rejects(relayed);await f.client.recoverAndClose();
  }
});
test('a refused gateway check ends every session',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(1000);
  f.options.reply=(operation,result)=>({ok:false,result});await assert.rejects(f.client.checkGateway());
  assert.equal(f.client.state,'HOLD');await assert.rejects(f.client.validate(handle));f.options.reply=null;await f.client.recoverAndClose();
});
test('the time a launch waits before its grant request does not count as the age of the grant',async()=>{
  const f=fixture();await f.ready();let first=true;
  const handle=await f.client.issue({...plan,ttl:15},async()=>{if(first){first=false;f.advance(5900);}},8000);
  assert.equal(f.client.renewalDelayMilliseconds(handle),5000);
  f.advance(7100);assert.equal(f.client.renewalOverdue(handle),false);assert.equal(f.client.renewalDelayMilliseconds(handle),3800);
  f.advance(10900);await f.client.renewCoordinated(handle);assert.equal(f.client.state,'RUNNING');
});
test('a policy read that takes too long only delays a renewal, because nothing was sent',async()=>{
  const f=fixture();await f.ready();let slow=false;
  const handle=await f.client.issue({...plan,ttl:60},async()=>{if(slow){slow=false;f.advance(28500);}});f.advance(20500);slow=true;
  await assert.rejects(f.client.renewCoordinated(handle,8000),{code:'GW_RENEWAL_DEFERRED'});
  assert.equal(f.calls.filter(value=>value.operation==='GatewayTransportIssue').length,1);
  await f.client.renewCoordinated(handle,8000);assert.equal(f.client.state,'RUNNING');
});
test('a grant answer that leaves no time for its check only delays the renewal',async()=>{
  const f=fixture();await f.ready();const handle=await f.client.issue(plan,f.policy);f.advance(10500);
  f.options.reply=(operation,result)=>{if(operation==='GatewayTransportIssue')f.advance(15450);return {ok:true,result};};
  await assert.rejects(f.client.renewCoordinated(handle,5900),{code:'GW_RENEWAL_DEFERRED'});f.options.reply=null;
  assert.equal(f.client.state,'RUNNING');f.advance(16500);await f.client.checkGateway();
  await f.client.renewCoordinated(handle,7000);assert.equal(f.client.renewalDelayMilliseconds(handle),40000);
});
// The real sign-in and sign-out against a fake gateway. Each helper request
// takes the next of the given times.
async function signing(){
  const leaf=Buffer.from('SYNTHETIC_NOT_A_CERTIFICATE'),pin=crypto.createHash('sha256').update(leaf).digest('hex');
  let clock=0,issued=0;const sockets=[],checks=[],times=[];const options={refuse:false,answer:0};
  const client=createGatewayNativeClient(build,{now:()=>clock,
    call:async(service,operation)=>{
      if(operation.startsWith('GatewayTransport'))clock+=times.shift()??0;
      if(operation==='GatewayTransportValidate'){checks.push(clock);if(options.refuse)return {ok:false};}
      if(operation==='GatewayTransportIssue')return {ok:true,result:{...grant(),grantId:'33333333-3333-4333-8333-'+(++issued).toString(16).padStart(12,'0'),webCertificateSha256:pin}};
      return {ok:true,result:{[operation==='GatewayTransportValidate'?'validated':operation==='GatewayRuntimeRecover'?'closed':'retained']:true}};
    },
    transport:(value,settings)=>createLocalGatewayTransport(value,settings,{now:()=>clock,connect:()=>{
      const socket=new GatewaySocket(leaf),write=socket._write;sockets.push(socket);queueMicrotask(()=>socket.emit('secureConnect'));
      // Only a write with data is a request. Node.js 22 adds an empty one.
      socket._write=(...args)=>{if(args[0].length)clock+=options.answer;write.apply(socket,args);};return socket;
    }})});
  await client.open();await client.start();
  const sent=method=>sockets.filter(socket=>socket.bytes.subarray(0,method.length).toString()===method).length;
  return {client,checks,times,options,sent,get issued(){return issued;},advance:value=>{clock+=value;},async check(handle){await client.validate(handle);await client.checkGateway();}};
}
test('a sign-out that meets a slow helper is tried again as long as its request was not sent',async()=>{
  const f=await signing(),long={...plan,ttl:120},handle=await f.client.issue(long,async()=>{}),other=await f.client.issue(long,async()=>{});f.checks.length=0;
  // Two slow checks leave too little time for the request, so nothing is sent.
  f.times.push(22000,22000,300,300,300);await f.client.end(handle);
  assert.equal(f.sent('DELETE'),1);assert.equal(f.checks.length,5);
  // With checks of 13 seconds it has time, as long as its grant is valid.
  f.times.push(13000,13000,13000);await f.client.end(other);
  assert.equal(f.sent('DELETE'),2);assert.equal(f.client.state,'RUNNING');
});
test('a sign-out is never repeated once its request was sent, nor when the grant is refused',async()=>{
  const late=await signing(),handle=await late.client.issue(plan,async()=>{});late.options.answer=15000;
  await assert.rejects(late.client.end(handle));assert.equal(late.sent('DELETE'),1);assert.equal(late.client.state,'HOLD');
  const refused=await signing(),other=await refused.client.issue(plan,async()=>{});refused.checks.length=0;refused.options.refuse=true;
  await assert.rejects(refused.client.end(other));assert.equal(refused.checks.length,1);assert.equal(refused.sent('DELETE'),0);assert.equal(refused.client.state,'HOLD');
});
test('a launch that runs out of time before its sign-in request is refused without ending other sessions',async()=>{
  const f=await signing(),open=await f.client.issue(plan,async()=>{});
  // A slow grant request, a slow first check and a slow second check.
  for(const times of [[4950],[300,4900],[300,300,3900]]){
    f.times.push(...times);await assert.rejects(f.client.issue(plan,async()=>{},6000),{code:'GW_GATEWAY_BUSY'});
    assert.equal(f.times.length,0);assert.equal(f.client.state,'RUNNING');f.advance(1000);await f.check(open);
  }
  assert.equal(f.issued,4);assert.equal(f.sent('POST'),1);
  const last=await f.client.issue(plan,async()=>{},6000);assert.equal(f.sent('POST'),2);await f.client.end(last);assert.equal(f.client.state,'RUNNING');
  // Once the gateway has answered, a late check only fails this launch. It is signed out again.
  f.times.push(300,300,300,4900,300,300,300);await assert.rejects(f.client.issue(plan,async()=>{},5700),{code:'GW_GATEWAY_BUSY'});
  assert.equal(f.sent('POST'),3);assert.equal(f.sent('DELETE'),2);assert.equal(f.client.state,'RUNNING');await f.client.validate(open);
});
test('a gateway that answers a sign-in or sign-out late, but within 15 seconds, ends no other session',async()=>{
  const f=await signing(),long={...plan,ttl:120},open=await f.client.issue(long,async()=>{}),other=await f.client.issue(long,async()=>{});
  // The launch is refused, and its session in the gateway is signed out again.
  f.options.answer=14000;await assert.rejects(f.client.issue(long,async()=>{},6000),{code:'GW_GATEWAY_BUSY'});
  assert.equal(f.sent('POST'),3);assert.equal(f.sent('DELETE'),1);assert.equal(f.client.state,'RUNNING');
  await f.client.end(other);assert.equal(f.sent('DELETE'),2);assert.equal(f.client.state,'RUNNING');
  // The check after the answer has time as well.
  f.options.answer=0;f.times.push(300,300,300,20000,300,300,300);await assert.rejects(f.client.issue(long,async()=>{},6000),{code:'GW_GATEWAY_BUSY'});
  assert.equal(f.sent('POST'),4);assert.equal(f.sent('DELETE'),3);assert.equal(f.client.state,'RUNNING');await f.client.validate(open);
  // Without an answer the outcome is uncertain, and that still ends everything.
  f.options.answer=15000;await assert.rejects(f.client.issue(long,async()=>{},6000));assert.equal(f.sent('POST'),5);assert.equal(f.client.state,'HOLD');
  await f.client.recoverAndClose();
});
test('a check or grant request that takes up to 30 seconds ends no session',async()=>{
  const f=await signing(),long={...plan,ttl:120},open=await f.client.issue(long,async()=>{});
  f.advance(1000);f.times.push(28000);await f.client.checkGateway();assert.equal(f.client.gatewayCheckAge(),0);assert.equal(f.client.state,'RUNNING');
  // A renewal and a launch whose grant comes too late leave it unused.
  f.advance(11000);f.times.push(28000);await assert.rejects(f.client.renewCoordinated(open,8000),{code:'GW_RENEWAL_DEFERRED'});assert.equal(f.client.state,'RUNNING');
  // The next quick check shows that the helper has recovered.
  f.advance(1000);f.times.push(300);await f.client.checkGateway();
  f.times.push(300,300);await f.client.renewCoordinated(open,8000);
  f.times.push(29000);await assert.rejects(f.client.issue({...plan,ttl:15},async()=>{},8000),{code:'GW_GATEWAY_BUSY'});
  assert.equal(f.sent('POST'),1);assert.equal(f.client.state,'RUNNING');await f.client.end(open);assert.equal(f.sent('DELETE'),1);await f.client.recoverAndClose();
});
