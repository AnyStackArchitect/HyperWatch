// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {captureGatewayOwnerIdentity,sameGatewayOwnerIdentity,captureGatewayOwnerReply,captureGatewayReconcileTarget} from '../src/gateway-owner-identity.mjs';
const commit='a'.repeat(40),tree='b'.repeat(40);
const owner=(core='c',epoch='d')=>({coreNonce:core.repeat(64),helperEpoch:epoch.repeat(64),sourceCommit:commit,sourceTree:tree});
const denied=work=>assert.throws(work,{code:'GW_OWNER_IDENTITY_REJECTED'});
test('owner metadata is copied, frozen and bound to full source and epoch',()=>{
  const raw=owner(),captured=captureGatewayOwnerIdentity(raw,commit,tree);assert.ok(Object.isFrozen(captured));raw.coreNonce='e'.repeat(64);
  assert.equal(captured.coreNonce,'c'.repeat(64));assert.equal(sameGatewayOwnerIdentity(captured,owner()),true);
  assert.equal(sameGatewayOwnerIdentity(captured,owner('e')),false);assert.equal(sameGatewayOwnerIdentity(captured,owner('c','e')),false);
  denied(()=>captureGatewayOwnerIdentity(owner(),'e'.repeat(40),tree));denied(()=>captureGatewayOwnerIdentity(owner(),commit,'e'.repeat(40)));
});
test('missing extra malformed accessor and inherited identity fields fail before getter effects',()=>{
  for(const field of Object.keys(owner())){
    const absent=owner();delete absent[field];denied(()=>captureGatewayOwnerIdentity(absent,commit,tree));
    for(const value of [null,1,{},'',owner()[field].slice(1),owner()[field]+'a',owner()[field].toUpperCase(),' '+owner()[field],owner()[field]+'\n'])
      denied(()=>captureGatewayOwnerIdentity({...owner(),[field]:value},commit,tree));
  }
  for(const raw of [null,[],{},Object.assign(Object.create(owner()),{}),{...owner(),extra:true},{...owner(),[Symbol('hidden')]:1}])denied(()=>captureGatewayOwnerIdentity(raw,commit,tree));
  let effects=0;const accessor=owner();Object.defineProperty(accessor,'helperEpoch',{enumerable:true,get(){effects++;return 'd'.repeat(64);}});
  denied(()=>captureGatewayOwnerIdentity(accessor,commit,tree));assert.equal(effects,0);
  const hidden=owner();Object.defineProperty(hidden,'helperEpoch',{value:'d'.repeat(64),enumerable:false});denied(()=>captureGatewayOwnerIdentity(hidden,commit,tree));
});
test('late old-owner receipts cannot certify a replacement owner or operation',()=>{
  const a=owner(),b=owner('e','f'),result={closed:true};
  const reply=captureGatewayOwnerReply({owner:a,result},a);assert.equal(reply.result,result);assert.ok(Object.isFrozen(reply.owner));
  denied(()=>captureGatewayOwnerReply({owner:a,result},b));denied(()=>captureGatewayOwnerReply({owner:b,result},a));
  denied(()=>captureGatewayOwnerReply({owner:{...a,helperEpoch:'f'.repeat(64)},result},a));
  for(const raw of [{result},{owner:a},{owner:a,result,extra:true}])denied(()=>captureGatewayOwnerReply(raw,a));
  // The identity parser deliberately does not turn an operation result false
  // into success: the existing strict lifecycle/grant caller must reject it.
  assert.equal(captureGatewayOwnerReply({owner:a,result:{closed:false}},a).result.closed,false);
});
test('reconciliation targets remain exact across absence replacement and lost maps',()=>{
  const a=owner(),b=owner('e','f');const absent=captureGatewayReconcileTarget(null,commit,tree);assert.equal(absent,null);
  const selected=captureGatewayReconcileTarget(a,commit,tree);a.coreNonce='f'.repeat(64);
  assert.equal(selected.coreNonce,'c'.repeat(64));assert.equal(sameGatewayOwnerIdentity(selected,b),false);
  // Recreating client metadata after restart preserves the old selector. It
  // provides no lookup of current and no fallback to another actual owner.
  const restarted=captureGatewayReconcileTarget(JSON.parse(JSON.stringify(selected)),commit,tree);
  assert.equal(sameGatewayOwnerIdentity(restarted,b),false);assert.equal(absent,null);
  denied(()=>captureGatewayReconcileTarget(undefined,commit,tree));denied(()=>captureGatewayReconcileTarget(null,commit.slice(1),tree));
});
