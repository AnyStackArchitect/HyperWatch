// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// State-only regression. Real browser dispatch is covered by auth-refresh-case.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
test('HW-03 confirmed identity downgrade survives an unrelated estate API failure',async()=>{
 const names=['document','fetch','history','location','setInterval','clearInterval'];
 const original=Object.fromEntries(names.map(name=>[name,globalThis[name]]));
 const app={innerHTML:''};let tick,role='Admin',estateUnavailable=false,modal=null,closed=0;
 let heldTarget, holdTargets=true, targetCount=0, authorizationStatus=200;
 globalThis.document={querySelector:selector=>selector==='#app'?app:selector==='#modal'?modal:null,querySelectorAll:()=>[],body:{insertAdjacentHTML(){}}};
 globalThis.history={replaceState(){}};globalThis.location={pathname:'/',search:''};
 globalThis.setInterval=callback=>{tick=callback;return 1;};globalThis.clearInterval=()=>{};
 globalThis.fetch=async input=>{
  const requestUrl=new URL(String(input),'http://hyperwatch.test');
  const marker='/public/api/';
  const route=requestUrl.protocol==='file:'&&requestUrl.pathname.includes(marker)?'/api/'+requestUrl.pathname.split(marker)[1]:requestUrl.pathname;
  if(route==='/api/targets'){
    targetCount++;
    if(holdTargets)await new Promise(resolve=>{heldTarget=resolve;});
  }
  if(authorizationStatus!==200 && route==='/api/auth/me')return new Response('{}',{status:authorizationStatus});
  if(estateUnavailable&&route==='/api/targets')return new Response(JSON.stringify({error:'Estate dependency unavailable'}),{status:500});
  const value=route==='/api/auth/me'?{name:'TEST\\reader',role,capabilities:{read:true,operate:role!=='Reader',admin:role==='Admin'}}:
   route==='/api/targets'?[{id:'owner-view',name:'Prior-role estate',targetType:'standalone',snapshot:null}]:
   route==='/api/maintenance'?{windows:[],suppressed:[]}:[];
  return new Response(JSON.stringify(value),{headers:{'content-type':'application/json'}});
 };
 try{
  await import('../public/app.js?auth-estate-failure');await new Promise(resolve=>setImmediate(resolve));
  for(let i=0;i<4;i++)await tick();
  assert.equal(targetCount,1,'four timer ticks must not replace a pending successful refresh');
  holdTargets=false;heldTarget();await new Promise(resolve=>setImmediate(resolve));
  assert.match(app.innerHTML,/data-action="access"/);
  modal={dataset:{authSignature:'TEST\\reader|Admin|admin|operator'},_hyperwatchClose(){closed++;modal=null;}};
  assert.match(app.innerHTML,/Prior-role estate/);
  role='Operator';estateUnavailable=true;await tick();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(closed,1,'the old privileged modal must close even when an estate request fails');
  assert.doesNotMatch(app.innerHTML,/data-action="access"/);
  assert.match(app.innerHTML,/>Operator</);
  assert.doesNotMatch(app.innerHTML,/Prior-role estate/,'Server projections from the last identity must be cleared before data refresh');
  assert.match(app.innerHTML,/Estate dependency unavailable/);
  authorizationStatus=503;await tick();
  assert.match(app.innerHTML,/Windows authorization provider/);
  assert.doesNotMatch(app.innerHTML,/data-action="access"|Active Directory/);
  authorizationStatus=403;await tick();
  assert.match(app.innerHTML,/Access denied/i);
 }finally{for(const name of names)globalThis[name]=original[name];}
});
