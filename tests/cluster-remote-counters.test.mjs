// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read=path=>readFileSync(new URL(`../${path}`,import.meta.url),'utf8');

// PowerShell remoting serializes nested objects to text, so a remote Get-Counter
// result loses every sample's CookedValue. Each remote counter read must return
// plain sample fields.
test('remote cluster counter reads return plain sample fields',()=>{
  for(const path of ['collector/Get-HyperWatchSnapshot.ps1','collector/Test-HyperWatchClusterAccess.ps1']){
    const source=read(path);
    const remoteReads=source.match(/Invoke-Command -Session \S+ -ScriptBlock \{\s*(?:#[^\n]*\s*)?\(?Get-Counter/g)||[];
    assert.equal(remoteReads.length,3,path);
    for(const read of source.matchAll(/\(Get-Counter [\s\S]*?-MaxSamples 1 -ErrorAction Stop\)\.CounterSamples \| ForEach-Object \{\s*\[pscustomobject\]@\{ Path = \[string\]\$_\.Path; InstanceName = \[string\]\$_\.InstanceName; CookedValue = \$_\.CookedValue; Status = \$_\.Status \}/g))assert.ok(read);
    assert.equal([...source.matchAll(/\)\.CounterSamples \| ForEach-Object \{\s*\[pscustomobject\]@\{ Path = /g)].length,3,path);
  }
});

// PowerShell passes $null to a [string] argument as an empty string, which makes
// ADSI bind with an empty user name ("The user name or password is incorrect").
test('cluster node identity lookup binds AD with the caller identity',()=>{
  const helpers=read('collector/HyperWatch.Helpers.psm1');
  assert.doesNotMatch(helpers,/DirectoryEntry\]::new\([^)]*\$null, \$null/);
  assert.equal([...helpers.matchAll(/DirectoryEntry\]::new\([^)]*\[NullString\]::Value, \[NullString\]::Value, \$directoryAuthentication\)/g)].length,2);
});
