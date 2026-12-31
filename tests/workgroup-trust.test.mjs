// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createStoredTargetTrustScope} from '../src/workgroup-trust.mjs';
const source=await readFile('src/workgroup-trust.mjs','utf8');

test('stored credential proof never retries or provisions TrustedHosts',async()=>{
  const scope=await createStoredTargetTrustScope('https-only.example.test');
  let attempts=0;
  const failure={ok:false,collectionError:'Stored-credential WinRM requires HTTPS; HTTP fallback is disabled.'};
  assert.equal(await scope.prove(async()=>{attempts++;return failure;}),failure);
  assert.equal(attempts,1);
  scope.commit();
  await scope.close();
  assert.doesNotMatch(source,/callHostHelperOperation|AddTrustedHost|RemoveTrustedHost|needsExactTrust/);
});

test('HTTPS proof results and errors pass through unchanged',async()=>{
  const scope=await createStoredTargetTrustScope('proof.example.test');
  const success={ok:true,stableIdentity:'host-1'};
  assert.equal(await scope.prove(async()=>success),success);
  await assert.rejects(()=>scope.prove(async()=>{throw new Error('TLS certificate rejected');}),/TLS certificate rejected/);
  await scope.close();
});

test('invalid endpoints and closed proof scopes fail closed',async()=>{
  for(const host of ['*','hv01,hv02','hv?.test','bad\nhost'])await assert.rejects(()=>createStoredTargetTrustScope(host),/exact/);
  const scope=await createStoredTargetTrustScope('closed.example.test');
  await scope.close();
  await assert.rejects(()=>scope.prove(async()=>({ok:true})),/scope is closed/);
  assert.throws(()=>scope.commit(),/scope is closed/);
});
