// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';

test('native fixture passes each role SID as a separate installer argument', {skip:process.platform !== 'win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-Command',String.raw`
    . ./tests/helpers/Native-ServiceFixture.ps1
    function powershell.exe { $script:observed=@($args); $global:LASTEXITCODE=0 }
    $access=[pscustomobject]@{groups=@(
      [pscustomobject]@{role='Admin';sid='S-1-5-32-544'},
      [pscustomobject]@{role='Operator';sid='S-1-5-32-551'},
      [pscustomobject]@{role='Reader';sid='S-1-5-32-545'})}
    $code=Install-NativeFixture 'package' 'install' 'data' 'logs' $access
    if($code -ne 0){throw 'Unexpected mocked installer failure.'}
    $script:observed|ConvertTo-Json -Compress
  `],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  const args=JSON.parse(result.stdout.trim());
  for(const [role,sid] of [['Admin','S-1-5-32-544'],['Operator','S-1-5-32-551'],['Reader','S-1-5-32-545']]){
    const index=args.indexOf(`-${role}GroupSid`);
    assert.ok(index>=0,`${role} must be a distinct parameter`);
    assert.equal(args[index+1],sid);
  }
});
