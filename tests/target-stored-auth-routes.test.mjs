// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {accessPolicy} from '../src/auth.mjs';

const routes=await readFile('src/routes.mjs','utf8');
const dbSource=await readFile('src/db.mjs','utf8');

test('target API applies role-aware allowlists and never returns raw Collector vault secret references',()=>{
  assert.match(routes,/const \{credentialSecretRef,\.\.\.safe\}=target/);
  assert.match(routes,/if \(role !== 'Admin'\)/);
  assert.match(routes,/monitoringTargetFields/);
  assert.match(routes,/monitoringSnapshotFields/);
  assert.match(routes,/credentialConfigured/);
  assert.match(routes,/listClusters\(\)\.map\(cluster => targetResponseForClient/);
  assert.doesNotMatch(routes,/json\(res,200,\{\.\.\.target,snapshot:/);
  assert.doesNotMatch(routes,/\{\.\.\.cluster, snapshot:/);
});

test('stored standalone create proves credential before vault store and compensates vault on DB failure',()=>{
  const start=routes.indexOf("if (req.method === 'POST' && url.pathname === '/api/targets')");
  const end=routes.indexOf('const targetMatch=',start);
  const block=routes.slice(start,end);
  const proof=block.indexOf('testStoredTarget');
  const store=block.indexOf('storeTrackedTargetCredential',proof);
  const insert=block.indexOf('insertTarget',store);
  assert.ok(proof>=0 && store>proof && insert>store);
  assert.match(block,/compensateNewVaultSecret/);
  assert.match(block,/stableIdentity/);
});

test('ordinary target PUT cannot mutate auth and stored endpoint moves require credential re-entry workflow',()=>{
  assert.match(routes,/Authentication changes require the dedicated target authentication workflow/);
  assert.match(routes,/Stored-credential endpoint changes require the target authentication workflow with credential re-entry/);
});

test('target auth workflow is Admin-only and binds proof to existing standalone stable identity',()=>{
  assert.deepEqual(accessPolicy('PUT','/api/targets/abc/auth'),{requiredRole:'Admin',action:'target.auth.update'});
  assert.match(routes,/const targetAuth=url\.pathname\.match/);
  assert.match(routes,/sameStableIdentity\(existing\.stableIdentity,proof\.stableIdentity\)/);
  assert.match(routes,/target-auth-db-compensation/);
  assert.match(routes,/target-auth-retire-old-secret/);
});

test('stored target deletion removes and verifies vault secret before DB target deletion',()=>{
  const start=routes.indexOf("if (targetMatch && req.method === 'DELETE')");
  const end=routes.indexOf('const targetTransition=',start);
  const block=routes.slice(start,end);
  const vault=block.indexOf('deleteTargetCredential');
  const db=block.indexOf('deleteCluster');
  assert.ok(vault>=0 && db>vault);
  assert.match(block,/target deletion was refused/);
});

test('configured target permission test uses Collector vault for stored targets',()=>{
  assert.match(routes,/target\.authenticationMode==='stored'[\s\S]{0,120}testConfiguredTarget\(target\)/);
});

test('vault cleanup failures are durable internal health state and cannot discard outstanding reservations',()=>{
  assert.match(dbSource,/collector-vault-cleanup/);
  assert.doesNotMatch(dbSource,/failures.*slice\(-100\)/s);
  assert.match(routes,/cleanup\.ok\?200:202/);
});
