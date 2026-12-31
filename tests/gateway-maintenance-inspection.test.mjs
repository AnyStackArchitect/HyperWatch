// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);

test('production maintenance observation does not pin the installed DLL during uninstall', {skip:process.platform!=='win32'}, async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'HyperWatchMaintenanceInspection-'));
  const powershell=path.join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const literal=value=>value.replaceAll("'","''");
  try{
    const service=path.join(root,'runtime','service');await fs.mkdir(service,{recursive:true});
    const assembly=path.join(service,'HyperWatch.GatewayOwner.dll');
    const compile=path.join(root,'compile.ps1'),inspect=path.join(root,'inspect.ps1');
    // Synthetic return data isolates the production loader and actual Windows
    // file lifetime. It grants no installed/native/guest acceptance.
    await fs.writeFile(compile,`$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\nnamespace HyperWatch.GatewayOwner { public sealed class Observation { public string SourceCommit {get{return "fixture-source";}} public bool NativeQualified {get{return false;}} } public static class GatewayInspection {public static Observation ReadForMaintenance(){return new Observation();}} }\n'@ -OutputAssembly '${literal(assembly)}'\n`);
    await execute(powershell,['-NoProfile','-NonInteractive','-File',compile],{windowsHide:true,timeout:30_000});
    const module=path.resolve('scripts/HyperWatch.GatewaySelection.psm1');
    await fs.writeFile(inspect,`$ErrorActionPreference='Stop'\nImport-Module '${literal(module)}' -ErrorAction Stop\n$m=Get-Module HyperWatch.GatewaySelection\n$result=& $m {param($install) Read-GatewayMaintenanceInspection $install} '${literal(root)}'\nif($result.SourceCommit -cne 'fixture-source' -or $result.NativeQualified -ne $false){throw 'Inspection projection changed'}\nRemove-Item -LiteralPath '${literal(assembly)}' -ErrorAction Stop\nif(Test-Path -LiteralPath '${literal(assembly)}'){throw 'Production maintenance observation retained installed DLL'}\n'PASS_MAINTENANCE_INSPECTION_FILE_LIFETIME_ONLY'\n`);
    const run=await execute(powershell,['-NoProfile','-NonInteractive','-File',inspect],{windowsHide:true,timeout:15_000});
    assert.match(run.stdout,/PASS_MAINTENANCE_INSPECTION_FILE_LIFETIME_ONLY/);
    await fs.writeFile(assembly,Buffer.alloc(4*1024*1024+1));
    const bounded=path.join(root,'bounded.ps1');
    await fs.writeFile(bounded,`$ErrorActionPreference='Stop'\nImport-Module '${literal(module)}' -ErrorAction Stop\n$m=Get-Module HyperWatch.GatewaySelection\n$rejected=$false;try{& $m {param($install) Read-GatewayMaintenanceInspection $install} '${literal(root)}'}catch{if($_.Exception.Message -match 'GW_SELECTION_BOUNDS'){$rejected=$true}else{throw}}\nif(-not $rejected){throw 'Unbounded inspection assembly read'}\n'PASS_BOUNDED_INSPECTION_READ'\n`);
    const rejected=await execute(powershell,['-NoProfile','-NonInteractive','-File',bounded],{windowsHide:true,timeout:15_000});
    assert.match(rejected.stdout,/PASS_BOUNDED_INSPECTION_READ/);
  }finally{await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
