// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

test('authenticated integration startup is bounded by elapsed time rather than an 80-poll race',async()=>{
  const source=await readFile(new URL('./auth-integration.test.mjs',import.meta.url),'utf8');
  const setup=source.split('async function startServer(')[1]?.split('async function stopServer(')[0];
  assert.ok(setup,'The authenticated integration startup helper must exist');
  assert.match(setup,/const startupDeadline=performance\.now\(\)\+20_000;/);
  assert.match(setup,/while\(performance\.now\(\)<startupDeadline/);
  assert.match(setup,/signal:AbortSignal\.timeout\(1_500\)/);
  assert.match(setup,/child\.exitCode===null && child\.signalCode===null && !startupError/);
  assert.match(setup,/response\.status===401 \|\| response\.status===403/);
  assert.match(setup,/child\.kill\('SIGTERM'\);/);
  assert.match(setup,/lastHealthStatus/);
  assert.doesNotMatch(setup,/for\(let i=0;i<80;i\+\+\)/);
});
