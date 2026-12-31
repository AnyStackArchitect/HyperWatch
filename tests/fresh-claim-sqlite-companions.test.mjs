// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {readFileSync} from 'node:fs';

test('fresh-install rollback recognizes only SQLite companions of unchanged claimed databases',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell':false,timeout:60000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./fresh-claim-sqlite-companions.ps1',import.meta.url))],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.verdict,'PASS');
  assert.equal(proof.cases,12);
});

test('claim enumeration adopts companions only through the identity-bound predicate and still refuses unknown entries',()=>{
  const source=readFileSync('scripts/HyperWatch.ProtectedState.psm1','utf8');
  const items=source.slice(source.indexOf('function Get-HyperWatchFreshClaimItems('),source.indexOf('function Test-HyperWatchFreshClaimEntries('));
  assert.match(items,/-not \$Claim\.entries\.ContainsKey\(\$key\) -and \(Test-HyperWatchFreshSqliteCompanion \$Claim \$key \$item\.PSIsContainer\)/);
  assert.match(items,/throw 'An unrecognized or replaced entry remains in a fresh destination\. Its contents were retained\.'/);
  const predicate=source.slice(source.indexOf('function Test-HyperWatchFreshSqliteCompanion('),source.indexOf('function Get-HyperWatchFreshClaimItems('));
  assert.match(predicate,/\\\.db\)-\(\?:journal\|wal\|shm\)\\z/);
  assert.match(predicate,/ObjectId\(\(Join-Path \$Claim\.path \$database\),\$false\)/);
  assert.doesNotMatch(predicate,/Remove-Item|RemoveClaimedObject/);
});
