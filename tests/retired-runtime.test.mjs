// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
test('retired cleanup derives the fixed Windows service SIDs without creating services',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','tests/retired-runtime-validate.ps1','-SidOnly'],{encoding:'utf8'});
  assert.equal(result.status,0,result.stdout+result.stderr);
  assert.equal(JSON.parse(result.stdout.trim()).cases,2);
});
test('retained recovery is explicitly selected and normal uninstall retains its native lease guard',async()=>{
  const setup=await readFile('scripts/Setup-HyperWatch.ps1','utf8');
  const uninstall=await readFile('scripts/Uninstall-HyperWatch.ps1','utf8');
  assert.match(setup,/RecoverRetainedData -and \(\$Action -ne 'Uninstall' -or -not \$RemoveData\)/);
  assert.match(uninstall,/if\(\$RecoverRetainedData -and -not \$offlineLease\)/);
  assert.match(uninstall,/Collector vault removal requires a proven native service offline lease/);
  const retired=await readFile('scripts/HyperWatch.RetiredRuntime.psm1','utf8');
  assert.match(retired,/refuses registered or pending-deletion services/);
  assert.match(retired,/surviving managed process/);
  assert.match(retired,/FileShare\]::None/);
  assert.match(retired,/StateFileLinks\]::Count/);
  assert.doesNotMatch(retired,/Stop-Process|Stop-Service|Remove-LocalGroup|Remove-Item/);
});
