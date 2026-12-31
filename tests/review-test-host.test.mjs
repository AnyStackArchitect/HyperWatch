// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const root=fileURLToPath(new URL('..',import.meta.url));
test('local-account fixture rejects DC or unknown host roles before all mutations',{
  skip:process.platform!=='win32'?'Requires actual Windows PowerShell semantics':false,
  timeout:60000
},()=>{
  // This fixture normally completes in under a second, but it launches Windows
  // PowerShell during the full parallel regression suite. Keep a generous bounded
  // timeout so transient runner contention cannot turn a proven guard into a false fail.
  const child=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(root,'tests/review-test-host.ps1')],{cwd:root,encoding:'utf8',timeout:45000});
  assert.equal(child.status,0,child.stderr+'\n'+child.stdout);
  const record=child.stdout.split(/\r?\n/).find(line=>line.trim().startsWith('{'));
  assert.ok(record,'Host-role guard must produce behavioral evidence');
  const result=JSON.parse(record);
  assert.equal(result.verdict,'PASS');
  assert.equal(result.cases,17);
  assert.equal(result.mutations,0);
});
test('all shipped and test PowerShell files parse on Windows',{
  skip:process.platform!=='win32'?'Requires actual Windows PowerShell parser':false,
  timeout:20000
},()=>{
  const child=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(root,'tests/review-powershell-tree.ps1')],{cwd:root,encoding:'utf8',timeout:18000});
  assert.equal(child.status,0,child.stderr+'\n'+child.stdout);
  const record=JSON.parse(child.stdout.trim());
  assert.equal(record.verdict,'PASS');
  assert.ok(record.files>30,'The full PowerShell tree must be parsed');
});
