// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createDialogManager,StaleUiOperation} from '../public/dialog-lifetime.js';
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return{promise,resolve,reject};};
function fixture(){
 let identity='admin',mounted=0,request,previousRoot;
 const manager=createDialogManager({identity:()=>identity,request:()=>request.promise,refresh:async()=>{},mount:()=>{
  mounted++;if(previousRoot)previousRoot.isConnected=false;
  const root={isConnected:true,querySelector:()=>({}),querySelectorAll:()=>[],_hyperwatchClose(){root.isConnected=false;root._hyperwatchOnClose?.();}};
  previousRoot=root;return root;
 }});
 return{manager,get mounted(){return mounted;},identity:value=>identity=value,request:()=>{request=deferred();return request;}};
}
for(const completion of ['success','failure']){
 test('HW-03 pending '+completion+' cannot revive a dialog after auth loss',async()=>{
  const f=fixture(),operation=f.manager.begin(),pending=f.request(),response=operation.api('/admin');
  f.identity('reader');f.manager.cancel();
  if(completion==='success')pending.resolve({secret:'old-role-data'});else pending.reject(new Error('old failure'));
  await assert.rejects(response,StaleUiOperation);
  assert.throws(()=>operation.showModal('Admin','old'),StaleUiOperation);assert.equal(f.mounted,0);
 });
}
test('HW-03 replacement wins when old transport ignores abort',async()=>{
 const f=fixture(),first=f.manager.begin();first.showModal('First','');const pending=f.request(),response=first.api('/slow');
 const second=f.manager.begin();second.showModal('Second','');pending.resolve({old:true});
 await assert.rejects(response,StaleUiOperation);assert.equal(second.current(),true);assert.equal(first.current(),false);assert.equal(f.mounted,2);
});
test('HW-01 closed modal result is discarded; current server failures remain actionable',async()=>{
 const f=fixture(),op=f.manager.begin();op.showModal('Save','');const pending=f.request(),response=op.api('/save');
 op.close();pending.reject(new Error('rejected'));await assert.rejects(response,StaleUiOperation);
 const current=f.manager.begin();current.showModal('New','');const next=f.request(),result=current.api('/save');
 next.reject(new Error('server failed'));await assert.rejects(result,/server failed/);assert.equal(current.current(),true);
});
test('HW-03 revoked then restored identical identity cannot revive an old generation',async()=>{
 const f=fixture(),old=f.manager.begin(),pending=f.request(),result=old.api('/admin');
 f.identity('reader');f.manager.cancel();f.identity('admin');const newer=f.manager.begin();
 pending.resolve({});await assert.rejects(result,StaleUiOperation);assert.equal(newer.current(),true);
});
test('HW-01 modal content replacement invalidates pending results from its prior root',async()=>{
 const f=fixture(),op=f.manager.begin();op.showModal('First','');const pending=f.request(),result=op.api('/save');
 op.showModal('Replacement','');pending.resolve({});await assert.rejects(result,StaleUiOperation);
});
