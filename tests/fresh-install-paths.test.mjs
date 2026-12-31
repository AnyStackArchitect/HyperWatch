// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('System Check rejects retained data before a fresh Install without changing it',{
  skip:process.platform!=='win32'?'Requires native Windows filesystem semantics':false,timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./fresh-install-paths.ps1',import.meta.url))],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.verdict,'PASS');assert.equal(proof.cases,12);
  assert.equal(proof.retainedDataUnchanged,true);
});

test('Fresh path checks apply only to Install and uninstall explicitly describes data retention',()=>{
  const source=readFileSync('scripts/HyperWatch.SetupPrerequisites.psm1','utf8');
  assert.match(source,/if\(\$Action -eq 'Install'\)\{\s*\$checks.Add\(\(Get-HyperWatchSetupFreshPathCheck 'fresh-install-path'[\s\S]*?'fresh-data-path'[\s\S]*?Assert-HyperWatchCleanSetupState \$setupRoot/);
  const wizard=readFileSync('installer/HyperWatch.Setup.cs','utf8');
  assert.match(wizard,/Retained data prevents a fresh Install at the same data path/);
  assert.match(wizard,/removeData.Checked[\s\S]*?application data was deleted[\s\S]*?application data was retained/);
});
