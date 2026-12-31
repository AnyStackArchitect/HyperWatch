// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source=await readFile('scripts/Manage-HyperWatchServices.ps1','utf8');

test('service creation does not flatten Windows PowerShell 5.1 native argument array',()=>{
  const start=source.indexOf('function Invoke-HyperWatchScCreate(');
  const end=source.indexOf('function Get-HyperWatchDefinitions(',start);
  assert.ok(start>=0&&end>start);
  const create=source.slice(start,end);
  assert.match(create,/Diagnostics\.ProcessStartInfo/);
  assert.match(create,/\$psi\.FileName=\$ScExe/);
  assert.match(create,/\$psi\.Arguments=\$args/);
  assert.match(create,/\$psi\.UseShellExecute=\$false/);
  assert.match(create,/\$psi\.RedirectStandardOutput=\$true/);
  assert.match(create,/\$psi\.RedirectStandardError=\$true/);
  assert.match(create,/\$process\.WaitForExit\(\)/);
  assert.ok(create.includes('binPath= "' + '\\' + '"'));
  assert.match(create,/type= own start=/);
  assert.match(create,/obj= "/);
  assert.match(create,/DisplayName= "/);
  assert.doesNotMatch(source,/Invoke-HyperWatchSc -Arguments @\('create'/);
});

test('native Windows service creation retains explicit names, roles, bootstrap identities and rollback',()=>{
  assert.match(source,/if\(\[string\]\$Definition.Name -notin \$allowedNames\)/);
  assert.match(source,/if\(\[string\]\$Definition.Role -notin @\('core','collector','helper'\)\)/);
  assert.match(source,/if\(\$account -notin @\('NT AUTHORITY\\LocalService','LocalSystem'\)\)/);
  assert.match(source,/Invoke-HyperWatchScCreate -Definition \$definition -StartType \$scStart/);
  assert.match(source,/if\(\$process.ExitCode -ne 0\)/);
  assert.match(source,/foreach\(\$name in @\(Get-Reversed @\(\$created\)\)\)/);
  assert.match(source,/Invoke-HyperWatchSc -Arguments @\('delete',\$name\)/);
});
