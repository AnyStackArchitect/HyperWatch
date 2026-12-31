// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {normalizeCollectionIdentityRequest} from '../src/collection-identity.mjs';

const helper=await readFile('scripts/Start-HyperWatchHostHelper.ps1','utf8');
const operations=await readFile('scripts/HyperWatch.HelperOperations.psm1','utf8');
const identity=await readFile('src/collection-identity.mjs','utf8');
const ipc=await readFile('src/service-ipc.mjs','utf8');

test('service runtime collection identity uses Host Helper allowlisted operations',()=>{
  for(const op of ['CollectorIdentityStatus','ValidateCollectorIdentity','ApplyCollectorIdentity','RestartCollector']){
    assert.match(helper,new RegExp(op));
    assert.match(ipc,new RegExp(op));
    assert.match(identity,new RegExp(op));
  }
  assert.match(helper,/HyperWatch\.HelperOperations\.psm1/);
  assert.match(operations,/HyperWatch\.CollectorIdentity\.psm1/);
});

test('service runtime identity change never asks Core to exit or restart',()=>{
  assert.match(identity,/serviceRuntime \? runServiceOperation\('RestartCollector'\)/);
  assert.doesNotMatch(helper+operations,/Stop-Process.*HyperWatchCore|Restart-Service.*HyperWatchCore/);
});

test('identity request accepts bounded previous password only for rollback proof',()=>{
  const value=normalizeCollectionIdentityRequest({kind:'service-account',account:'CONTOSO\\svc-hw',password:'new-secret',previousPassword:'old-secret'},{requirePassword:true});
  assert.equal(value.previousPassword,'old-secret');
  assert.throws(()=>normalizeCollectionIdentityRequest({kind:'service-account',account:'CONTOSO\\svc-hw',password:'x',previousPassword:'bad\nsecret'},{requirePassword:true}),/Previous service-account password is invalid/);
});

test('Host Helper clears one-time passwords after apply and never serializes them into result state',()=>{
  assert.match(operations,/function Invoke-HyperWatchIdentityChange[\s\S]*?finally\{\s*\$password=\$null\s*\$previousPassword=\$null\s*Clear-HyperWatchPayloadPasswords \$Payload/);
  assert.match(operations,/function Invoke-HyperWatchIdentityValidation[\s\S]*?finally\{\s*\$password=\$null\s*Clear-HyperWatchPayloadPasswords \$Payload/);
  assert.match(operations,/if\(-not \$started\)\{Clear-HyperWatchPayloadPasswords \$Payload\}/);
  assert.match(operations,/foreach\(\$name in @\('password','previousPassword'\)\)\{if\([^{]*\{\$Payload\.\$name=\$null\}\}/);
});
