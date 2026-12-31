// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);

test('local Windows runner preserves native stderr and actual nonzero exits with quoted arguments',{skip:process.platform!=='win32'},async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-local-runner '));
  const literal=value=>value.replaceAll("'","''");
  const powershell=path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe');
  try{
    const child=path.join(directory,'native child.ps1');
    await fs.writeFile(child,"param([string]$Value,[int]$Code)\n[Console]::Out.WriteLine($Value)\n[Console]::Error.WriteLine('fixture-native-stderr')\nexit $Code\n");
    const fixture=path.join(directory,'verify.ps1');
    const runner=path.resolve('scripts/Invoke-LocalValidation.ps1');
    await fs.writeFile(fixture,`$ErrorActionPreference='Stop'
$null=Get-Command Get-FileHash -ErrorAction Stop
Import-Module '${literal(path.resolve('scripts/HyperWatch.Validation.psm1'))}' -Force
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile('${literal(runner)}',[ref]$null,[ref]$errors)
if($errors){throw 'Runner parse failed'}
$definition=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-Check'},$true)
if(-not $definition){throw 'Production runner function is missing'}
. ([ScriptBlock]::Create($definition.Extent.Text))
$source='${literal(directory)}';$output=$source
$results=New-Object System.Collections.Generic.List[object]
$value='value with spaces "quote" and trailing\\'
$null=Invoke-Check 'success' '${literal(powershell)}' @('-NoProfile','-NonInteractive','-File','${literal(child)}','-Value',$value,'-Code','0')
$null=Invoke-Check 'failure' '${literal(powershell)}' @('-NoProfile','-NonInteractive','-File','${literal(child)}','-Value',$value,'-Code','7')
if($results.Count -ne 2 -or $results[0].exitCode -ne 0 -or $results[1].exitCode -ne 7){throw 'Native stderr changed the real exit verdict'}
foreach($entry in $results){
  if((Get-Content -LiteralPath (Join-Path $output $entry.log) -Raw).TrimEnd() -cne $value){throw 'Native argument quoting or stdout changed'}
  if((Get-Content -LiteralPath (Join-Path $output $entry.stderr) -Raw).TrimEnd() -cne 'fixture-native-stderr'){throw 'Original native stderr was not retained'}
  if((Get-FileHash -LiteralPath (Join-Path $output $entry.stderr)).Hash.ToLowerInvariant() -cne $entry.stderrSha256){throw 'Native stderr digest differs'}
}
@{success=$results[0].status;failure=$results[1].status;originalStreamsRetained=$true}|ConvertTo-Json -Compress
`);
    // Node may inherit PowerShell 7 module paths. Use Windows PowerShell's
    // own built-ins for this Windows PowerShell 5 harness regression.
    const env={...process.env};
    for(const key of Object.keys(env))if(key.toLowerCase()==='psmodulepath')delete env[key];
    env.PSModulePath=path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/Modules');
    const result=await execute(powershell,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fixture],{timeout:30000,env});
    assert.equal(result.stderr,'');
    assert.deepEqual(JSON.parse(result.stdout.trim()),{success:'PASS',failure:'FAIL',originalStreamsRetained:true});
  }finally{
    assert.ok(path.resolve(directory).startsWith(path.resolve(os.tmpdir())+path.sep));
    await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});
