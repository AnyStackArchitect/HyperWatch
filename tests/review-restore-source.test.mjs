// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const root=fileURLToPath(new URL('..',import.meta.url));
test('Windows rollback source identity handles short and long paths without accepting another backup',{
  skip:process.platform!=='win32'?'Requires Windows path canonicalization and real PowerShell':false,
  timeout:30000
},()=>{
  const env={...process.env};
  const pathKey=Object.keys(env).find(key=>key.toLowerCase()==='path')||'PATH';
  env[pathKey]=path.dirname(process.execPath)+path.delimiter+(env[pathKey]||'');
  const child=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(root,'tests/review-restore-source.ps1')],{cwd:root,env,encoding:'utf8',timeout:28000});
  assert.equal(child.status,0,child.stderr+'\n'+child.stdout);
  const record=child.stdout.split(/\r?\n/).find(line=>line.trim().startsWith('{'));
  assert.ok(record,'Actual rollback fixture must emit evidence');
  const result=JSON.parse(record);
  assert.equal(result.verdict,'PASS');
  assert.equal(result.cases,13);
  assert.equal(result.realCliRollback,true);
  assert.equal(typeof result.aliasCoverage,'boolean');
});
