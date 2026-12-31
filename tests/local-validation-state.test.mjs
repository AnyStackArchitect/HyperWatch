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
const literal=v=>v.replaceAll("'","''");
test('validation checkpoints survive failure and timeout; resume never duplicates completed work',{skip:process.platform!=='win32',timeout:240000},async()=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-validation-state-'));
 const ps=path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe');
 const env={...process.env,PSModulePath:path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/Modules')};
 try{
 const fixture=path.join(dir,'test.ps1');
 await fs.writeFile(fixture,`$ErrorActionPreference='Stop'
Import-Module '${literal(path.resolve('scripts/HyperWatch.Validation.psm1'))}' -Force
$root='${literal(dir)}';$out=Join-Path $root 'results'
[IO.Directory]::CreateDirectory($out)|Out-Null
$child=Join-Path $root 'child.ps1'
@'
param([string]$Mode,[string]$Marker)
Add-Content -LiteralPath $Marker -Value $Mode
[Console]::Error.WriteLine('native stderr retained')
if($Mode -eq 'hang'){Start-Sleep 120}
if($Mode -eq 'fail'){exit 7}
'@ | Set-Content -LiteralPath $child
$marker=Join-Path $root 'calls.txt'
$plan=@('pass','fail','hang','independent')|ForEach-Object{
 @{name=$_;exe='${literal(ps)}';args=@('-NoProfile','-NonInteractive','-File',$child,'-Mode',$_,'-Marker',$marker);timeoutSeconds=$(if($_ -ceq 'hang'){3}else{60});dependsOn=@();heavy=$false}
}
$identity=@{head='fixed';tree='fixed';content='one'}
$receipt=Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity}
if(($receipt.checks.status -join ',') -cne 'PASS,FAIL,FAIL,PASS'){throw 'Failure blocked independent work or timeout was hidden'}
if($receipt.checks[2].reason -cne 'TIMEOUT' -or -not $receipt.checks[2].cleanupConfirmed){throw 'Timeout/cleanup missing'}
$before=[IO.File]::ReadAllText($marker)
$again=Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity} -Resume
if([IO.File]::ReadAllText($marker) -cne $before){throw 'Resume duplicated a terminal phase'}
$passedLog=Join-Path $out 'pass.log';$savedLog=[IO.File]::ReadAllBytes($passedLog)
[IO.File]::Move($passedLog,($passedLog+'.retained'))
$refused=$false;try{Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity} -Resume}catch{$refused=$true}
if(-not $refused){throw 'Resume accepted a missing completed log'}
[IO.File]::Move(($passedLog+'.retained'),$passedLog)
[IO.File]::AppendAllText($passedLog,'tampered')
$refused=$false;try{Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity} -Resume}catch{$refused=$true}
if(-not $refused){throw 'Resume accepted changed log bytes'}
[IO.File]::WriteAllBytes($passedLog,$savedLog)
$copy=Join-Path $root 'controlled-node.exe';[IO.File]::Copy('${literal(process.execPath)}',$copy)
$toolOut=Join-Path $root 'tool-results';[IO.Directory]::CreateDirectory($toolOut)|Out-Null
$toolPlan=@(@{name='copied-tool';exe=$copy;args=@('-e','process.exit(0)');timeoutSeconds=60;dependsOn=@();heavy=$false})
$null=Invoke-HyperWatchValidationPlan -Plan $toolPlan -Source $root -Output $toolOut -Identity $identity -ReadIdentity {$identity}
[IO.File]::AppendAllText($copy,'changed executable overlay')
$refused=$false;try{Invoke-HyperWatchValidationPlan -Plan $toolPlan -Source $root -Output $toolOut -Identity $identity -ReadIdentity {$identity} -Resume}catch{$refused=$true}
if(-not $refused){throw 'Resume accepted a replaced executable at the same path'}
$refused=$false;try{Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity @{head='changed';tree='fixed';content='one'} -ReadIdentity {$identity} -Resume}catch{$refused=$true}
if(-not $refused){throw 'Source drift was accepted'}
$lock=[IO.File]::Open((Join-Path $out 'owner.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{$refused=$false;try{Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity} -Resume}catch{$refused=$true};if(-not $refused){throw 'Duplicate worker admitted'}}finally{$lock.Dispose()}
$data=Get-Content -LiteralPath (Join-Path $out 'local-results.json') -Raw|ConvertFrom-Json
$data.checks[-1]=[pscustomobject]@{name='independent';status='BLOCKED';exitCode=$null;reason='RESOURCE_ADMISSION';resources=@{freeHostGiB=0}}
Write-HyperWatchValidationJson (Join-Path $out 'local-results.json') $data
$again=Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity} -Resume
if($again.checks[-1].status -cne 'PASS' -or $again.history[-1].status -cne 'BLOCKED'){throw 'Never-started block could not resume with preserved history'}
$before=[IO.File]::ReadAllText($marker)
$data=Get-Content -LiteralPath (Join-Path $out 'local-results.json') -Raw|ConvertFrom-Json
$data.checks[0].status='RUNNING'
Write-HyperWatchValidationJson (Join-Path $out 'local-results.json') $data
$again=Invoke-HyperWatchValidationPlan -Plan $plan -Source $root -Output $out -Identity $identity -ReadIdentity {$identity} -Resume
if($again.checks[0].reason -cne 'INTERRUPTED_NO_REPLAY' -or [IO.File]::ReadAllText($marker) -cne $before){throw 'Interrupted work replayed'}
if(-not(Test-HyperWatchValidationResources 10 10 20 1) -or (Test-HyperWatchValidationResources 9.99 10 20 1) -or (Test-HyperWatchValidationResources 20 10 20 2)){throw 'Resource boundary wrong'}
'PASS_DURABLE_BOUNDED_VALIDATION'
`);
 const result=await execute(ps,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fixture],{env,timeout:220000});
 assert.match(result.stdout,/PASS_DURABLE_BOUNDED_VALIDATION/);
 }finally{await fs.rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

