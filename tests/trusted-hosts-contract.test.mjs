// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const module=await readFile('scripts/HyperWatch.TrustedHosts.psm1','utf8');
const helper=await readFile('scripts/Start-HyperWatchHostHelper.ps1','utf8');
const operations=await readFile('scripts/HyperWatch.HelperOperations.psm1','utf8');
const ipc=await readFile('src/service-ipc.mjs','utf8');
const protectedState=await readFile('scripts/HyperWatch.ProtectedState.psm1','utf8');

test('TrustedHosts helper accepts only one exact host and rejects wildcard or list syntax',()=>{
  assert.match(module,/wildcards and lists are not allowed/);
  assert.match(module,/\[\\r\\n\\0,\*\?\]/);
  assert.match(module,/\^\[A-Za-z0-9\]\[A-Za-z0-9\._:-\]\*\$/);
  assert.doesNotMatch(module,/TrustedHosts\s+-Value\s+['"]?\*/i);
  assert.doesNotMatch(module,/CredSSP|LocalAccountTokenFilterPolicy/i);
});

test('TrustedHosts helper preserves unrelated host state and removes only HyperWatch-owned entries',()=>{
  assert.match(module,/trusted-hosts\.json/);
  assert.match(module,/owned=@\(\)/);
  assert.match(module,/if\(-not \$owned\.Count\)/);
  assert.match(module,/Where-Object \{-not \$_\.Equals\(\$hostValue/);
  assert.match(protectedState,/SetAccessRuleProtection\(\$true,\$false\)/);
  assert.match(protectedState,/S-1-5-18/);
  assert.match(protectedState,/S-1-5-32-544/);
  assert.match(module,/Assert-HyperWatchStateObject \$path/);
});

test('TrustedHosts add and remove compensate Windows state when ownership ledger commit fails',()=>{
  assert.match(module,/TrustedHosts mutation was rolled back because its ownership ledger could not be committed/);
  assert.match(module,/TrustedHosts removal was rolled back because its ownership ledger could not be committed/);
  assert.match(module,/manual repair is required/);
  const restoreMatches=module.match(/Set-Item -LiteralPath WSMan:\\localhost\\Client\\TrustedHosts -Value \$previousValue/g)||[];
  assert.equal(restoreMatches.length,2);
});

test('Host Helper exposes only fixed exact-host TrustedHosts operations through protected IPC',()=>{
  for(const op of ['TrustedHostStatus','AddTrustedHost','RemoveTrustedHost']){
    assert.match(helper,new RegExp(op));
    assert.match(ipc,new RegExp(op));
  }
  assert.match(helper,/TrustedHosts helper payload must contain only host/);
  assert.match(helper,/\$names\.Count -ne 1/);
  for(const [op,command] of [['TrustedHostStatus','Get-HyperWatchTrustedHostStatus'],['AddTrustedHost','Add-HyperWatchTrustedHost'],['RemoveTrustedHost','Remove-HyperWatchTrustedHost']]){
    assert.ok(helper.includes("'"+op+"'{@{host=Get-HyperWatchExactHostPayload $message.payload};break}"));
    assert.ok(operations.includes("'"+op+"'{"+command+' -HostName ([string]$Payload.host);break}'));
  }
  assert.doesNotMatch(helper+operations,/Set-Item .*TrustedHosts/);
});
