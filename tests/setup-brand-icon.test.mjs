// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

test('Windows Setup executable and actual form use the reviewed HyperWatch icon',{
  skip:process.platform!=='win32'?'Requires Windows native PE resources and WinForms':false,timeout:60000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./setup-brand-icon.ps1',import.meta.url))],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const proof=JSON.parse(result.stdout.trim());
  assert.equal(proof.verdict,'PASS');assert.equal(proof.cases,5);
  assert.equal(proof.nativeResourcesChecked,true);assert.equal(proof.productionFormIconChecked,true);
});

test('Shipping and visual Setup builds embed the icon and package validation checks it',()=>{
  const build=readFileSync('scripts/Build-HyperWatchPackage.ps1','utf8');
  assert.match(build,/\/win32icon:\$iconPath/);
  assert.match(build,/'scripts\/HyperWatch.SetupIcon.psm1'/);
  assert.match(readFileSync('tests/Capture-HyperWatchSetupVisual.ps1','utf8'),/\/win32icon:[\s\S]*?HyperWatch.Setup.ico/);
  assert.match(readFileSync('scripts/Test-HyperWatchPackage.ps1','utf8'),/Assert-HyperWatchSetupIcon -ExecutablePath/);
});
