// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {EventEmitter} from 'node:events';
import {callHyperWatchService,HYPERWATCH_IPC_PACKAGE_VERSION} from '../src/service-ipc.mjs';
const key=Buffer.alloc(32,71);
const socket=handler=>{
  const stream=new EventEmitter();stream.connecting=false;stream.destroy=()=>{};
  stream.write=bytes=>handler(stream,JSON.parse(bytes));return stream;
};
const proof=hello=>crypto.createHmac('sha256',key).update(`HyperWatch-ServiceIpc-auth-v1|${hello.service}|${hello.packageVersion}|${hello.nonce}`).digest('base64');

test('an impostor or replayed endpoint never receives a credential-bearing frame',async()=>{
  for(const attack of ['echo','wrong-key','old-nonce','wrong-service','no-response']){
    const frames=[];
    const stream=socket((s,hello)=>{
      frames.push(hello);
      if(attack==='no-response'){queueMicrotask(()=>s.emit('end'));return;}
      const response={kind:'server-auth',nonce:hello.nonce,proof:proof(hello)};
      if(attack==='echo')response.proof=hello.nonce;
      if(attack==='wrong-key')response.proof=Buffer.alloc(32).toString('base64');
      if(attack==='old-nonce')response.nonce='a'.repeat(64);
      if(attack==='wrong-service')response.proof=proof({...hello,service:'collector'});
      queueMicrotask(()=>s.emit('data',Buffer.from(JSON.stringify(response)+'\n')));
    });
    await assert.rejects(callHyperWatchService('helper','ApplyCollectorIdentity',{password:'one-time-secret'},
      {connect:()=>stream,authenticationKey:key,timeoutMs:1000}),/authentication|complete response/);
    assert.equal(frames.length,1);assert.equal(frames[0].kind,'server-auth');
    assert.ok(!JSON.stringify(frames).includes('one-time-secret'));
  }
});

test('authenticated mutation loss is classified indeterminate and never replayed',async()=>{
  for(const failure of ['end','error','invalid-json','missing-outcome','timeout','unproven-rollback']){
    let connections=0,requests=0;
    const stream=socket((s,frame)=>queueMicrotask(()=>{
      if(frame.kind==='server-auth'){s.emit('data',Buffer.from(JSON.stringify({kind:frame.kind,nonce:frame.nonce,proof:proof(frame)})+'\n'));return;}
      requests++;assert.equal(frame.payload.password,'one-time-secret');
      if(failure==='end')s.emit('end');
      if(failure==='error')s.emit('error',Object.assign(new Error('broken pipe'),{code:'ENOENT'}));
      if(failure==='invalid-json')s.emit('data',Buffer.from('bad\n'));
      if(failure==='missing-outcome')s.emit('data',Buffer.from(JSON.stringify({protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:frame.requestId})+'\n'));
      if(failure==='unproven-rollback')s.emit('data',Buffer.from(JSON.stringify({protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:frame.requestId,ok:false,outcomeIndeterminate:true,error:'rollback unproven'})+'\n'));
    }));
    await assert.rejects(callHyperWatchService('helper','ApplyCollectorIdentity',{password:'one-time-secret'},
      {connect:()=>{connections++;return stream;},authenticationKey:key,timeoutMs:100}),error=>error.code==='HYPERWATCH_IPC_OUTCOME_INDETERMINATE');
    assert.equal(requests,1);assert.equal(connections,1);
  }
});

test('authenticated definitive failures do not pretend a mutation is still running',async()=>{
  const stream=socket((s,frame)=>queueMicrotask(()=>s.emit('data',Buffer.from(JSON.stringify(frame.kind==='server-auth'
    ? {kind:frame.kind,nonce:frame.nonce,proof:proof(frame)}
    : {protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:frame.requestId,ok:false,outcomeIndeterminate:false,error:'validation refused'})+'\n'))));
  await assert.rejects(callHyperWatchService('helper','ApplyCollectorIdentity',{}, {connect:()=>stream,authenticationKey:key}),
    error=>error.code!=='HYPERWATCH_IPC_OUTCOME_INDETERMINATE'&&/validation refused/.test(error.message));
});
