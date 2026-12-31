// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const app=await readFile('public/app.js','utf8');
const count=token=>app.split(token).length-1;

test('Step 12 browser application has one canonical tail and no duplicated modal definitions',()=>{
  for(const token of [
    'async function smtpModal',
    'async function accessModal',
    "globalThis.addEventListener?.('pagehide'",
    'function thresholdsModal',
    'function policyResourceOptions'
  ]) assert.equal(count(token),1,token+' must occur exactly once');
  const terminal='setInterval(() => pollDashboard().catch(() => {}), 15000);';
  assert.match(app,/async function pollDashboard\(\) \{\s*if \(accountSession\.signedOff\(\)\) return;/);
  assert.equal(count(terminal),1);
  assert.equal(app.slice(app.lastIndexOf(terminal)).trim(),terminal);
});

test('Step 12 Connections source is intact around Collector identity state',()=>{
  assert.match(app,/let currentConfiguredKind=status\.configuredKind\|\|'built-in';/);
  assert.match(app,/configuredAccount\.slice\(-1\)==='\$'/);
  assert.match(app,/const collectorReady=status\.serviceManaged===true&&status\.running===true;/);
  assert.match(app,/const clusters = state\.clusters;/);
});
