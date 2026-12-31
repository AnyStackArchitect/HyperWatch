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

test('publication reconciliation preserves evidence and fences every interrupted transition',{
  skip:process.platform!=='win32',timeout:120000,
},async t=>{
  const temporary=await fs.mkdtemp(path.join(os.tmpdir(),'hw-publication-recovery-'));
  try{
    const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),[
      '-NoLogo','-NoProfile','-NonInteractive','-File',path.resolve('tests/GatewayPublication.Recovery.ps1'),
      '-ModulePath',path.resolve('scripts/HyperWatch.GatewayPublicationRecovery.psm1'),'-Temporary',temporary,
    ],{timeout:110000,windowsHide:true,maxBuffer:256*1024,env:{...process.env,
      PSModulePath:path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/Modules')}});
    assert.equal(result.stderr,'');assert.ok(result.stdout.trimStart().startsWith('{'),result.stdout.slice(0,1200));const report=JSON.parse(result.stdout);
    assert.equal(report.verdict,'PASS_OWNED_FILE_PUBLICATION_RECOVERY_NOT_NATIVE_QUALIFICATION');
    assert.ok(report.checks>=35);assert.ok(report.interruptionCases>=7);
    t.diagnostic(`${report.checks} owned-file checks; ${report.interruptionCases} interrupted boundaries; native qualification remains separate`);
    for(const name of ['realAclValidation','realServices','realRuntimeLease','nativeOwnerEffects'])assert.equal(report[name],false);
  }finally{
    assert.equal(path.dirname(path.resolve(temporary)),path.resolve(os.tmpdir()));
    assert.ok(path.basename(temporary).startsWith('hw-publication-recovery-'));
    await fs.rm(temporary,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});

test('a folder rename waits for a program that briefly holds a file in it',{skip:process.platform!=='win32'},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-publication-rename-'));
  try{
    const script=path.join(root,'busy.ps1');
    await fs.writeFile(script,`param([string]$Module,[string]$Root)
$ErrorActionPreference='Stop'
$recovery=Import-Module $Module -PassThru
$source=Join-Path $Root 'inbox';$destination=Join-Path $Root 'archived'
function Move-Folder([int]$Retry=10000){& $recovery {param($s,$d,$r) Move-PublicationRecoveryDirectory $s $d $r} $source $destination $Retry}
function Open-Held {[IO.File]::Open((Join-Path $source 'request.json'),'Open','Read','Read')}
$null=New-Item -ItemType Directory $source;[IO.File]::WriteAllText((Join-Path $source 'request.json'),'request')
# A folder that stays in use is an error, and nothing moves.
$held=Open-Held
try{$refused=$false;try{Move-Folder 300}catch{$refused=$true}}finally{$held.Dispose()}
if(-not $refused -or (Test-Path -LiteralPath $destination) -or -not(Test-Path -LiteralPath (Join-Path $source 'request.json'))){throw 'A busy folder was not left unchanged.'}
$held=Open-Held
$release=[PowerShell]::Create().AddScript('param($file) Start-Sleep -Milliseconds 700;$file.Dispose()').AddArgument($held)
$pending=$release.BeginInvoke()
Move-Folder
$null=$release.EndInvoke($pending);$release.Dispose()
if((Test-Path -LiteralPath $source) -or [IO.File]::ReadAllText((Join-Path $destination 'request.json')) -cne 'request'){throw 'The folder was not renamed.'}
# Any other error, here a missing folder, is reported without waiting.
$clock=[Diagnostics.Stopwatch]::StartNew();$refused=$false;try{Move-Folder 30000}catch{$refused=$true}
if(-not $refused -or $clock.ElapsedMilliseconds -ge 15000){throw 'A missing folder was retried.'}
'PASS'
`);
    const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script,
      '-Module',path.resolve('scripts/HyperWatch.GatewayPublicationRecovery.psm1'),'-Root',root],{windowsHide:true,timeout:60000});
    assert.equal(result.stdout.trim(),'PASS');
  }finally{await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('the state file writer waits for a program that briefly holds the file',{skip:process.platform!=='win32'},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-state-write-'));
  try{
    const script=path.join(root,'busy.ps1');
    await fs.writeFile(script,`param([string]$Module,[string]$Root)
$ErrorActionPreference='Stop'
$state=Import-Module $Module -PassThru
# Only the access rules are replaced: they need an elevated owner.
& $state {
  function script:Initialize-HyperWatchStateDirectory($Path){}
  function script:Protect-HyperWatchStateObject($Path,$Readers){}
  function script:Assert-HyperWatchStateObject($Path,$Readers){}
}
$folder=Join-Path $Root 'state';$null=New-Item -ItemType Directory $folder;$file=Join-Path $folder 'state.json'
function Write-State($Value){& $state {param($p,$v) Write-HyperWatchStateJson $p $v} $file $Value}
function Assert-State([string]$Value){
  if(([IO.File]::ReadAllText($file)|ConvertFrom-Json).value -cne $Value){throw "Expected $Value."}
  if(@([IO.Directory]::GetFileSystemEntries($folder)).Count -ne 1){throw 'A temporary file was left.'}
}
Write-State @{value='first'};Assert-State 'first'
$held=[IO.File]::Open($file,'Open','Read','Read')
$release=[PowerShell]::Create().AddScript('param($file) Start-Sleep -Milliseconds 700;$file.Dispose()').AddArgument($held)
$pending=$release.BeginInvoke()
Write-State @{value='second'}
$null=$release.EndInvoke($pending);$release.Dispose();Assert-State 'second'
# A file that stays in use is an error, and the last state is kept.
$held=[IO.File]::Open($file,'Open','Read','Read')
try{$refused=$false;try{Write-State @{value='third'}}catch{$refused=$true}}finally{$held.Dispose()}
if(-not $refused){throw 'A busy file was not reported.'};Assert-State 'second'
'PASS'
`);
    const result=await execute(path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script,
      '-Module',path.resolve('scripts/HyperWatch.ProtectedState.psm1'),'-Root',root],{windowsHide:true,timeout:60000});
    assert.equal(result.stdout.trim(),'PASS');
  }finally{await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('installed package files are read under installed-execution trust, not the private state policy',async()=>{
  const text=await fs.readFile('scripts/HyperWatch.GatewayPublicationRecovery.psm1','utf8');
  // Program Files grants Users read; the state policy refused it on a real install.
  for(const m of text.matchAll(/Read-PublicationRecovery\w*File\s+\(Join-Path \$Paths?\.install[^\n]*/g))
    assert.match(m[0],/^Read-PublicationRecoveryInstalledFile /,m[0]);
  const body=text.slice(text.indexOf('function Read-PublicationRecoveryInstalledFile'),text.indexOf('function Read-PublicationRecoveryFile'));
  assert.match(body,/Assert-HyperWatchInstalledExecutionTrust \$Path/);
  assert.match(body,/\[IO\.File\]::Open\(\$Path,'Open','Read','Read'\)/);
});

test('lifecycle functions load the Offline module before calling its service checks',async()=>{
  // The recovery tool imports Lifecycle without Setup's global Offline import.
  const text=await fs.readFile('scripts/HyperWatch.Lifecycle.psm1','utf8');
  const parts=text.split(/^function /m).slice(1);
  for(const part of parts){
    const name=part.slice(0,part.indexOf(' '));
    const use=part.search(/Assert-HyperWatchServiceLeaseIdentity|Get-HyperWatchServiceDefinitions/);
    if(use<0)continue;
    const load=part.indexOf("Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1'");
    assert.ok(load>=0&&load<use,name+' calls an Offline function before importing it');
  }
});

test('simplified Where-Object filters keep a space before the value so Windows PowerShell 5.1 can parse them',async()=>{
  const {readdir,readFile:read}=await import('node:fs/promises');
  const offenders=[];
  for(const dir of ['scripts','collector']){
    for(const name of await readdir(dir)){
      if(!/\.ps(m?1)$/i.test(name))continue;
      const text=await read(dir+'/'+name,'utf8');
      // `Where-Object Name -ceq'X'` fails in 5.1: "An operator is required".
      for(const m of text.matchAll(/(?:Where-Object|\?)\s+[A-Za-z]+\s+-c?(?:eq|ne|in|notin|like|notlike|match|notmatch|contains)['"$]/gi))offenders.push(dir+'/'+name+': '+m[0]);
    }
  }
  assert.deepEqual(offenders,[]);
});
