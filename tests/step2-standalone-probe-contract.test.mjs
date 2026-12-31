// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

// Compare the real WinRM diagnostic producer to the native acceptance script.
// The mock uses a legacy 'domain' check and cannot establish this contract.
test('live standalone acceptance checks actually emitted by the remote probe',async()=>{
  const [producer,acceptance]=await Promise.all([
    readFile('collector/Test-HyperWatchStandaloneAccess.Remote.ps1','utf8'),
    readFile('tests/step2-live-standalone.ps1','utf8')
  ]);
  const emitted=new Set(
    [...producer.matchAll(/\b(?:Add-Check|Run-Check)\s+'([^']+)'/g)].map(match=>match[1])
  );
  const list=acceptance.match(/foreach\(\$id in @\(([^)]+)\)\)/);
  assert.ok(list,'native acceptance must check explicit live diagnostic IDs');
  const required=[...list[1].matchAll(/'([^']+)'/g)].map(match=>match[1]);
  assert.ok(required.includes('identity'),'live host identity check is mandatory');
  assert.ok(required.includes('hyperv'),'live Hyper-V inventory check is mandatory');
  assert.deepEqual(required.filter(id=>!emitted.has(id)),[],
    'acceptance must not require diagnostic check IDs absent from the real producer');
  assert.match(producer,/partOfDomain=\s*if\(\$cs\)/,
    'real producer must expose structured domain membership');
  assert.match(producer,/domain=\s*if\(\$cs\)/,
    'real producer must expose structured domain name');
  assert.match(acceptance,/\$diagnostics\.partOfDomain/);
  assert.match(acceptance,/\$diagnostics\.domain/);
  assert.match(acceptance,/\$cs\.Domain/);
});
