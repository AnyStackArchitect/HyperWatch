// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import {createAccountSession} from '../public/account-menu.js';
const app=await readFile('public/app.js','utf8');
const start=app.indexOf('const api = async (path, init = {}) => {');
const end=app.indexOf('\n};',start)+3;
assert.ok(start>=0&&end>start);
function api(fetch,accountSession=createAccountSession(()=>null)){
  const context=vm.createContext({fetch,AbortSignal,accountSession,applicationUrl:path=>path});
  vm.runInContext(app.slice(start,end)+';globalThis.request=api;',context);
  return context.request;
}
test('a deadline during response-body read remains a visible timeout, not a swallowed dialog cancellation',async()=>{
  const request=api(async()=>({ok:true,status:200,json:async()=>{
    await new Promise(resolve=>setTimeout(resolve,20));throw Object.assign(new Error('Body aborted'),{name:'AbortError'});
  }}));
  await assert.rejects(()=>request('/api/system/backup',{method:'POST',timeoutMs:5}),error=>error.name==='TimeoutError');
});
test('explicit dialog cancellation remains cancellation even if the deadline also expires',async()=>{
  const controller=new AbortController();controller.abort();
  const request=api(async()=>{await new Promise(resolve=>setTimeout(resolve,20));throw Object.assign(new Error('Cancelled'),{name:'AbortError'});});
  await assert.rejects(()=>request('/api/targets/test',{signal:controller.signal,timeoutMs:5}),error=>error.name==='AbortError');
});
test('structured server mutation uncertainty survives the browser HTTP boundary',async()=>{
  const request=api(async()=>({ok:false,status:502,json:async()=>({error:'The operation outcome is unproven',outcomeIndeterminate:true})}));
  await assert.rejects(()=>request('/api/system/backup',{method:'POST'}),error=>error.status===502&&error.outcomeIndeterminate===true);
});

test('sign-off wins over an expired deadline and rejects an old body after sign-in',async()=>{
  const session=createAccountSession(()=>null);
  let finish,started;const ready=new Promise(resolve=>started=resolve);
  const request=api(async()=>({ok:true,status:200,json:()=>{started();return new Promise(resolve=>finish=resolve);}}),session);
  const pending=request('/api/targets',{timeoutMs:5});await ready;
  await new Promise(resolve=>setTimeout(resolve,20));session.signOff();session.signIn();finish({secret:'old view'});
  await assert.rejects(()=>pending,error=>error.name==='AbortError');
});

test('sign-off during an error-body read cannot surface stale server errors',async()=>{
  const session=createAccountSession(()=>null);let finish,started;const ready=new Promise(resolve=>started=resolve);
  const request=api(async()=>({ok:false,status:500,json:()=>{started();return new Promise(resolve=>finish=resolve);}}),session);
  const pending=request('/api/targets');await ready;session.signOff();finish({error:'stale private detail'});
  await assert.rejects(()=>pending,error=>error.name==='AbortError');
});
