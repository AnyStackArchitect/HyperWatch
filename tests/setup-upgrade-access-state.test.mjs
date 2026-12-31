// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const setup=await readFile('scripts/Setup-HyperWatch.ps1','utf8');

test('Setup passes its durable access-group ledger into the 1.3 upgrade transaction',()=>{
  assert.match(setup,/-AccessGroupStatePath/);
  assert.match(setup,/\$AccessGroupStatePath/);
  assert.match(setup,/BootstrapAdministrator/);
});

test('Setup persists only a verified post-upgrade three-role SID ledger',()=>{
  assert.match(setup,/Manage-HyperWatchAccessGroups\.ps1'.*?-Mode Status/s);
  assert.match(setup,/accessStatus\.ok/);
  assert.match(setup,/@\(\$accessStatus\.groups\)\.Count -ne 3/);
  assert.match(setup,/Set-StateProperty \$state 'accessGroups'/);
});
