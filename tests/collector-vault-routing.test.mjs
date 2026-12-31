// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const client=await readFile('src/collector-service-client.mjs','utf8');
const worker=await readFile('src/collector-service-worker.mjs','utf8');
const service=await readFile('scripts/Start-HyperWatchCollector.ps1','utf8');

test('normal stored collection sends only secretRef metadata from Core and decrypts inside Collector worker',()=>{
  assert.match(client,/secretRef:normalized\.credentialSecretRef\|\|null/);
  assert.doesNotMatch(client,/collectTarget[\s\S]{0,1000}password/);
  assert.match(worker,/vault\.read\(/);
  assert.match(worker,/credentialSecretRef/);
});

test('Collector exposes only explicit vault and stored-target operations',()=>{
  for(const op of ['TestStoredTarget','StoreCredential','DeleteCredential','VaultStatus']){
    assert.match(service,new RegExp(op));
    assert.match(worker,new RegExp(op));
  }
  assert.doesNotMatch(service,/PowerShell|ScriptBlock::Create/);
});

test('collection jobs bind target id type endpoint revision auth mode secret ref and deadline',()=>{
  for(const key of ['jobId','targetId','targetType','endpoint','configurationRevision','authenticationMode','secretRef','deadline']){
    assert.match(client,new RegExp(key));
    assert.match(worker,new RegExp(key));
  }
  assert.match(worker,/deadline is invalid or expired/);
});

test('transient stored password is accepted only by TestStoredTarget or StoreCredential and cleared in worker',()=>{
  assert.match(worker,/operation==='TestStoredTarget'/);
  assert.match(worker,/operation==='StoreCredential'/);
  assert.match(worker,/credential\.password=''/);
  assert.match(worker,/password=''/);
});
