// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const serviceRuntimeScripts=[
  'scripts/Manage-HyperWatchServices.ps1',
  'scripts/HyperWatch.CollectorIdentity.psm1',
  'scripts/HyperWatch.Offline.psm1',
  'scripts/HyperWatch.ServiceIpc.psm1',
  'scripts/Start-HyperWatchHostHelper.ps1'
];

test('service runtime scripts never assign PowerShell read-only Host automatic variable',async()=>{
  for(const path of serviceRuntimeScripts){
    const source=await readFile(path,'utf8');
    assert.doesNotMatch(source,/\$host\s*=/i,path+' must not assign the read-only PowerShell Host automatic variable');
  }
});
