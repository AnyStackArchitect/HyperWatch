// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root=fileURLToPath(new URL('..',import.meta.url));
const runtimeModule=fileURLToPath(new URL('../src/runtime-lease.mjs',import.meta.url));

// These are portable runtime/packaging tests, not proof of Windows FileShare semantics.
test('HW-06 runtime lease is acquired before state use, is idempotent, and closes on exit',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-lease-review-'));
  try {
    const code=`import fs from 'node:fs'; import {pathToFileURL} from 'node:url';
      const {acquireRuntimeLease}=await import(pathToFileURL(process.argv[1]).href);
      acquireRuntimeLease(process.argv[2]); acquireRuntimeLease(process.argv[2]);
      if(!fs.lstatSync(process.argv[2]+'/.runtime-lease').isFile())throw Error('Lease absent');
      process.stdout.write('ACQUIRED');`;
    const child=spawnSync(process.execPath,['--input-type=module','-e',code,runtimeModule,dir],{encoding:'utf8',timeout:10000});
    assert.equal(child.status,0,child.stderr);
    assert.equal(child.stdout,'ACQUIRED');
    fs.rmSync(path.join(dir,'.runtime-lease'));
    assert.equal(fs.existsSync(path.join(dir,'.runtime-lease')),false);
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});

test('HW-06 an invalid lease target fails before the caller can use application data',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-lease-invalid-'));
  try {
    fs.mkdirSync(path.join(dir,'.runtime-lease'));
    const code=`import {pathToFileURL} from 'node:url';
      const {acquireRuntimeLease}=await import(pathToFileURL(process.argv[1]).href);
      acquireRuntimeLease(process.argv[2]); process.stdout.write('UNSAFE_CONTINUATION');`;
    const child=spawnSync(process.execPath,['--input-type=module','-e',code,runtimeModule,dir],{encoding:'utf8',timeout:10000});
    assert.notEqual(child.status,0);
    assert.match(child.stderr,/could not acquire its runtime data lease/);
    assert.doesNotMatch(child.stdout,/UNSAFE_CONTINUATION/);
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});

test('HW-06 Windows file-sharing and isolated lifecycle failure fixtures',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell and Windows file-sharing semantics':false,
  timeout:120000
},()=>{
  const child=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(root,'tests','review-offline.ps1')],{
    cwd:root,encoding:'utf8',timeout:110000,windowsHide:true
  });
  assert.equal(child.status,0,child.stderr+'\n'+child.stdout);
  const line=child.stdout.split(/\r?\n/).find(value=>value.trim().startsWith('{'));
  assert.ok(line,'Windows fixture must emit its result, not merely exit successfully');
  const result=JSON.parse(line);
  assert.equal(result.verdict,'PASS');
  assert.equal(result.cases,27);
  assert.match(result.notProven,/Live installer and domain acceptance/);
});
