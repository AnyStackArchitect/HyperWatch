// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Setup records SNI creation only after successful reservation creation',()=>{
  const setup=readFileSync(new URL('../scripts/Setup-HyperWatch.ps1',import.meta.url),'utf8');
  assert.match(setup,/sniReservationCreated=\$false/);
  assert.match(setup,/New-Item \$sslPath -Value \$cert -SSLFlags 1 \| Out-Null\s+Save-HyperWatchCreatedSniReservation \$State/);
  assert.match(setup,/function Save-HyperWatchCreatedSniReservation\(\$State\)\{[\s\S]*Set-StateProperty \$State.iis 'sniReservationCreated' \$true\s+Save-State \$State/);
});
test('Rollback preserves concurrent unowned SNI mappings even with the selected certificate',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell ownership semantics':false,
  timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',fileURLToPath(new URL('./iis-sni-transaction-ownership.ps1',import.meta.url))],{encoding:'utf8',timeout:28000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const evidence=JSON.parse(result.stdout.trim());
  assert.equal(evidence.verdict,'PASS');
  assert.equal(evidence.cases,4);
  assert.equal(evidence.renewalCases,12);
  assert.equal(evidence.productionBlockExecuted,true);
});
