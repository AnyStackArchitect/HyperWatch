// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';

test('the IIS bridge takes the role from current group members, not from a kept sign-in',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1 and .NET Framework':false,
  timeout:60000
},()=>{
  const fixture=fileURLToPath(new URL('./iis-auth-bridge-current-access.ps1',import.meta.url));
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fixture],{encoding:'utf8',timeout:58000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  const {verdict,cases,skipped}=JSON.parse(result.stdout.trim());
  // Three cases need a signed-in local account and are skipped for a domain account.
  assert.deepEqual({verdict,total:cases+skipped},{verdict:'PASS',total:79});
  assert.ok(skipped===0||skipped===3);
});

// No test here has a domain controller. Without any of these, no domain user is Admin.
test('the bridge asks the domain for everything a role depends on',()=>{
  const source=fs.readFileSync(new URL('../iis/HyperWatch.WindowsAuthBridge.cs',import.meta.url),'utf8');
  assert.match(source,/SearchScope\.Base, "userAccountControl", "accountExpires", "tokenGroups"\)/);
});
