// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const paths=[
  'scripts/Manage-HyperWatchServices.ps1',
  'scripts/HyperWatch.CollectorIdentity.psm1',
  'scripts/HyperWatch.Offline.psm1'
];

test('service ownership tolerates only canonical SCM ImagePath normalization',async()=>{
  for(const path of paths){
    const source=await readFile(path,'utf8');
    assert.match(source,/function Test-HyperWatchOwnedImagePath/);
    assert.match(source,/\.Trim\(\)/);
    assert.match(source,/if\(\$[A-Za-z]+ -match '\\s'\)\{return \$false\}/);
    assert.match(source,/StringComparison\]::OrdinalIgnoreCase/);
  }
});
