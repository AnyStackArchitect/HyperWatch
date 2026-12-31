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
test('actual selection replacement preserves a null backup name under Windows PowerShell',{
  skip:process.platform!=='win32',timeout:10000,
},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-selection-replace-'));
  try{
    const source=path.join(root,'selection.tmp'),destination=path.join(root,'config.ps1');
    await fs.writeFile(source,'selected bytes\r\n');await fs.writeFile(destination,'original bytes\r\n');
    const script=path.join(root,'replace.ps1');
    await fs.writeFile(script,`param([string]$Module,[string]$Source,[string]$Destination)
$ErrorActionPreference='Stop'
Import-Module $Module -ErrorAction Stop
$selectionModule=Get-Module HyperWatch.GatewaySelection
& $selectionModule {param($s,$d) Invoke-GatewaySelectionReplace $s $d} $Source $Destination
`);
    await execute('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-File',script,
      '-Module',path.resolve('scripts/HyperWatch.GatewaySelection.psm1'),'-Source',source,'-Destination',destination],{windowsHide:true,timeout:7000});
    assert.equal(await fs.readFile(destination,'utf8'),'selected bytes\r\n');
    assert.deepEqual((await fs.readdir(root)).sort(),['config.ps1','replace.ps1']);
  }finally{await fs.rm(root,{recursive:true,force:true});}
});

test('selection replacement waits for a program that holds the configuration for a moment',{
  skip:process.platform!=='win32',timeout:20000,
},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-selection-busy-'));
  try{
    const script=path.join(root,'busy.ps1');
    await fs.writeFile(script,`param([string]$Module,[string]$Root)
$ErrorActionPreference='Stop'
Import-Module $Module -ErrorAction Stop
$selectionModule=Get-Module HyperWatch.GatewaySelection
$source=Join-Path $Root 'selection.tmp';$destination=Join-Path $Root 'config.ps1'
function Reset-Files {[IO.File]::WriteAllText($source,'selected');[IO.File]::WriteAllText($destination,'original')}
function Invoke-Replace([int]$Retry=5000){& $selectionModule {param($s,$d,$r) Invoke-GatewaySelectionReplace $s $d $r} $source $destination $Retry}
Reset-Files
$held=[IO.File]::Open($destination,'Open','Read','Read')
$release=[PowerShell]::Create().AddScript('param($file) Start-Sleep -Milliseconds 700;$file.Dispose()').AddArgument($held)
$pending=$release.BeginInvoke()
Invoke-Replace
$null=$release.EndInvoke($pending);$release.Dispose()
if([IO.File]::ReadAllText($destination) -cne 'selected' -or (Test-Path -LiteralPath $source)){throw 'The replacement did not happen.'}
# A file that stays in use is an error, and neither file changes.
Reset-Files
$held=[IO.File]::Open($destination,'Open','Read','Read')
try{$refused=$false;try{Invoke-Replace 300}catch{$refused=$true}}finally{$held.Dispose()}
if(-not $refused -or [IO.File]::ReadAllText($destination) -cne 'original' -or [IO.File]::ReadAllText($source) -cne 'selected'){throw 'A busy file was not left unchanged.'}
# Any other error is reported without waiting.
[IO.File]::Delete($destination);$clock=[Diagnostics.Stopwatch]::StartNew()
$refused=$false;try{Invoke-Replace}catch{$refused=$true}
if(-not $refused -or $clock.ElapsedMilliseconds -ge 3000){throw 'A missing file was retried.'}
'PASS'
`);
    const result=await execute('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-File',script,
      '-Module',path.resolve('scripts/HyperWatch.GatewaySelection.psm1'),'-Root',root],{windowsHide:true,timeout:15000});
    assert.equal(result.stdout.trim(),'PASS');
  }finally{await fs.rm(root,{recursive:true,force:true});}
});
