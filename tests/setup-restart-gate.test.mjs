// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';

test('local certificate creation refuses a pending Windows restart before any persistent change (HW-01/HW-02)',()=>{
  const source=readFileSync('scripts/New-HyperWatchLocalCertificate.ps1','utf8');
  const gate=source.indexOf('if(Test-HyperWatchSetupPendingReboot){');
  assert.ok(gate>0,'pending restart gate is missing');
  assert.ok(source.indexOf("Join-Path $PSScriptRoot 'HyperWatch.SetupPrerequisites.psm1'")<gate);
  for(const mutation of ['Initialize-HyperWatchStateDirectory $SetupStateRoot','New-SelfSignedCertificate','Write-HyperWatchStateJson']){
    assert.ok(gate<source.indexOf(mutation),`${mutation} must follow the restart gate`);
  }
  assert.match(source.slice(gate,gate+300),/throw 'Windows has a pending restart\.[^']*No certificate was created\.'/);
});

test('certificate helper refusals reach Setup as one complete JSON reason (HW-45)',()=>{
  const source=readFileSync('scripts/New-HyperWatchLocalCertificate.ps1','utf8');
  const trap=source.indexOf('trap {');
  assert.ok(trap>0 && trap<source.indexOf('if(Test-HyperWatchSetupPendingReboot){'),'the JSON trap must cover the restart refusal');
  assert.match(source.slice(trap,trap+200),/ok=\$false;error=\[string\]\$_\.Exception\.Message\} \| ConvertTo-Json -Compress\s+exit 1/);
  const wizard=readFileSync('installer/HyperWatch.Setup.cs','utf8');
  assert.match(wizard,/throw new InvalidOperationException\(HelperFailureDetail\(result\.Item2, "Certificate helper exited with code "/);
  assert.match(wizard,/private static string HelperFailureDetail\(string output, string fallbackPrefix\)[\s\S]{0,700}Text\(parsed, "error"\)/);
  if(process.platform==='win32'){
    const run=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','scripts/New-HyperWatchLocalCertificate.ps1','-HostName','bad..name'],{encoding:'utf8'});
    assert.equal(run.status,1);
    const last=run.stdout.trim().split(/\r?\n/).pop();
    assert.deepEqual(JSON.parse(last),{ok:false,error:'The requested HTTPS hostname is invalid. Enter a valid DNS hostname first.'});
  }
});

test('the shared pending restart detector keeps all three Windows signals',()=>{
  const source=readFileSync('scripts/HyperWatch.SetupPrerequisites.psm1','utf8');
  const fn=source.slice(source.indexOf('function Test-HyperWatchSetupPendingReboot'),source.indexOf('function Test-HyperWatchSetupPathWithin'));
  assert.match(fn,/Component Based Servicing\\RebootPending/);
  assert.match(fn,/WindowsUpdate\\Auto Update\\RebootRequired/);
  assert.match(fn,/PendingFileRenameOperations/);
  assert.match(source,/Export-ModuleMember[^\n]*Test-HyperWatchSetupPendingReboot/);
});
