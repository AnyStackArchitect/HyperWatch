// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// State/handler regression using the complete production app module.
// Real DOM dispatch and redraw are also covered by browser/action-lifetime-cases.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';

let serial=0;
async function withApp(check) {
  const keys=['document','fetch','history','location','setInterval','clearInterval'];
  const originals=Object.fromEntries(keys.map(key=>[key,globalThis[key]]));
  const response=value=>new Response(JSON.stringify(value),{headers:{'content-type':'application/json'}});
  const requests=[];
  let tick,html='',buttons=new Map(),role='Operator',failReload=false;
  const cluster={id:'c1',targetType:'cluster',name:'Fixture',endpoint:'fixture.example.test',pollIntervalSeconds:60,lastSuccessfulPollAt:new Date().toISOString(),lastError:null,
    snapshot:{clusterId:'c1',clusterName:'Fixture',collectedAt:new Date().toISOString(),nodes:[],vms:[],csvs:[],cau:null,quorum:null,
      vmInventory:{complete:true,expectedCount:0,collectedCount:0},health:{score:100,storage:30,compute:30,resiliency:25,operations:15},capacity:{available:false,reason:'No running VMs'},alerts:[]}};
  const app={set innerHTML(value){
    html=value;buttons=new Map();
    for(const match of value.matchAll(/<button\b([^>]*data-action="([^"]+)"[^>]*)>/g)){
      const handlers={};buttons.set(match[2],{disabled:/\bdisabled\b/.test(match[1]),addEventListener(event,fn){handlers[event]=fn;},click(){return handlers.click?.({currentTarget:this});}});
    }
  },get innerHTML(){return html;}};
  globalThis.document={querySelector:selector=>selector==='#app'?app:buttons.get(selector.match(/^\[data-action="([^"]+)"\]$/)?.[1])||null,querySelectorAll:()=>[],body:{insertAdjacentHTML(){}}};
  globalThis.location={pathname:'/',search:'?target=c1'};
  globalThis.history={replaceState(_state,_title,url){globalThis.location.search=url.startsWith('?')?url:'';}};
  // The dashboard poll is the first interval; the refresh counter (HW-35) adds its own.
  globalThis.setInterval=callback=>{tick??=callback;return 1;};globalThis.clearInterval=()=>{};
  globalThis.fetch=async(input,init={})=>{
    const requestUrl=new URL(String(input),'http://hyperwatch.test');
    const marker='/public/api/';
    const route=requestUrl.protocol==='file:'&&requestUrl.pathname.includes(marker)?'/api/'+requestUrl.pathname.split(marker)[1]:requestUrl.pathname;
    if(init.method==='POST')return new Promise(resolve=>requests.push({route,resolve}));
    if(route==='/api/auth/me')return response({name:'TEST\\operator',role,capabilities:{read:true,operate:role==='Operator',admin:false}});
    if(route==='/api/targets')return failReload?new Response('{"error":"fixture reload failure"}',{status:500}):response([cluster]);
    if(route==='/api/maintenance')return response({windows:[],suppressed:[]});
    return response([]);
  };
  try{
    await import('../public/app.js?refresh-lifetime-'+(++serial));await new Promise(resolve=>setImmediate(resolve));
    await check({button:()=>buttons.get('refresh'),poll:()=>tick(),requests,response,setRole:value=>{role=value;},setReloadFailure:value=>{failReload=value;}});
  }finally{
    for(const pending of requests)pending.resolve(response({}));
    await new Promise(resolve=>setImmediate(resolve));
    for(const key of keys)globalThis[key]=originals[key];
  }
}

test('HW-01 full app retains cluster refresh admission across periodic redraw',async()=>withApp(async c=>{
  const original=c.button(),pending=original.click();
  assert.equal(original.disabled,true);
  await c.poll();
  const replacement=c.button();assert.notEqual(replacement,original);
  assert.equal(replacement.disabled,true,'redraw must retain the in-flight state');
  await replacement.click();assert.equal(c.requests.length,1,'handler must also reject a duplicate invocation');
  c.requests[0].resolve(c.response({}));await pending;
  assert.equal(c.button().disabled,false);
  const retry=c.button().click();assert.equal(c.requests.length,2);
  c.requests[1].resolve(c.response({}));await retry;
}));

test('HW-01 rejected refresh and failed reload still release the current guard',async()=>withApp(async c=>{
  const pending=c.button().click();await c.poll();c.setReloadFailure(true);
  c.requests[0].resolve(new Response('{"error":"fixture refresh failure"}',{status:500}));await pending;
  assert.equal(c.button().disabled,false);
  c.setReloadFailure(false);const retry=c.button().click();assert.equal(c.requests.length,2);
  c.requests[1].resolve(c.response({}));await retry;
}));

test('HW-01 a detached Operator refresh control cannot submit after a Reader downgrade',async()=>withApp(async c=>{
  const old=c.button();c.setRole('Reader');await c.poll();
  assert.equal(c.button(),undefined);
  const invocation=old.click();assert.equal(c.requests.length,0);await invocation;
}));
