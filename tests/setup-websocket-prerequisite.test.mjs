// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

test('native Setup feature selection requires the IIS WebSocket proxy prerequisite in every monitoring profile',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell':false,timeout:15000,
},()=>{
  const executable=process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const script="Import-Module './scripts/HyperWatch.SetupPrerequisites.psm1' -ErrorAction Stop; $result=@{}; foreach($profile in @('Standalone','Cluster','Both')){$result[$profile]=@(Get-HyperWatchSetupRequiredWindowsFeatures -MonitoringProfile $profile)}; $result|ConvertTo-Json -Compress";
  const result=spawnSync(executable,['-NoProfile','-NonInteractive','-Command',script],{
    encoding:'utf8',timeout:12000,env:windowsPowerShellEnvironment(process.env,executable),
  });
  assert.equal(result.status,0,result.stderr);
  const profiles=JSON.parse(result.stdout.trim());
  for(const profile of ['Standalone','Cluster','Both']){
    assert.ok(profiles[profile].includes('Web-WebSockets'),profile+' cannot proxy managed RDP WebSockets without the IIS feature');
    assert.equal(new Set(profiles[profile]).size,profiles[profile].length);
  }
  assert.ok(!profiles.Standalone.includes('Hyper-V-PowerShell'));
});

test('owned WebSocket feature installation can be reconciled by the ordinary uninstaller',()=>{
  const uninstall=readFileSync('scripts/Uninstall-HyperWatch.ps1','utf8');
  const allowlist=/\$allowedOwnedFeatures=@\(([^\r\n]+)\)/.exec(uninstall);
  assert.ok(allowlist,'owned Windows feature validation must remain present');
  assert.match(allowlist[1],/'Web-WebSockets'/);
});
