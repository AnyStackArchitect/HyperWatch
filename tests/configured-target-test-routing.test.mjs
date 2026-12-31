// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const client=await readFile('src/collector-service-client.mjs','utf8');
const worker=await readFile('src/collector-service-worker.mjs','utf8');
const service=await readFile('scripts/Start-HyperWatchCollector.ps1','utf8');

test('configured target tests use revision-bound Collector jobs and vault resolution for stored auth',()=>{
  assert.match(client,/export async function testConfiguredTarget/);
  assert.match(client,/'TestConfiguredTarget'/);
  assert.match(client,/job:collectionJob\(normalized\)/);
  assert.match(worker,/operation==='TestConfiguredTarget'/);
  assert.match(worker,/validateJob\(payload\.job,target\)/);
  assert.match(worker,/vault\.read\(/);
  assert.match(service,/TestConfiguredTarget/);
});
