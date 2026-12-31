// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile), literal=v=>v.replaceAll("'","''");
test('collector bounds both streams, input, cancellation and owned descendants',{skip:process.platform!=='win32',timeout:45000},async()=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-collector-budget-'));
 const ps=path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe');
 try{
 for(const folder of ['scripts','src','runtime/node','runtime/service'])await fs.mkdir(path.join(dir,folder),{recursive:true});
 await fs.copyFile('scripts/HyperWatch.CollectorWorker.psm1',path.join(dir,'scripts/HyperWatch.CollectorWorker.psm1'));
 await fs.copyFile(process.execPath,path.join(dir,'runtime/node/node.exe'));
  await execute(path.join(process.env.WINDIR,'Microsoft.NET/Framework64/v4.0.30319/csc.exe'),['/nologo','/target:library','/warnaserror+','/out:'+path.join(dir,'runtime/service/HyperWatch.CollectorProcess.dll'),path.resolve('services/CollectorProcess.cs'),path.resolve('services/OwnedProcess.cs')],{timeout:20000});
 await fs.writeFile(path.join(dir,'src/collector-service-worker.mjs'),"process.stdin.resume();process.stdin.on('end',()=>{process.stderr.write(Buffer.alloc(2*1024*1024,65),()=>{process.stdout.write('{}');});});");
 const fixture=path.join(dir,'test.ps1');
 await fs.writeFile(fixture,`$ErrorActionPreference='Stop'
Import-Module '${literal(path.join(dir,'scripts/HyperWatch.CollectorWorker.psm1'))}' -Force
$refused=$false;try{$null=Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{}}catch{$refused=$_.Exception.Message -match 'output limit|stderr.*large'}
if(-not $refused){throw 'Unbounded stderr was accepted'}
$worker='${literal(path.join(dir,'src/collector-service-worker.mjs'))}'
[IO.File]::WriteAllText($worker,"process.stdin.resume();process.stdin.on('end',()=>{process.stdout.write(Buffer.alloc(26*1024*1024,65));});")
$refused=$false;try{$null=Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{}}catch{$refused=$_.Exception.Message -match 'output limit'}
if(-not $refused){throw 'Oversize stdout accepted'}
[IO.File]::WriteAllText($worker,"setInterval(()=>{},1000);")
$age=[Diagnostics.Stopwatch]::StartNew();$refused=$false
try{$null=Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{text=('A'*900000)}}catch{$refused=$_.Exception.Message -match 'timed out'}
if(-not $refused -or $age.ElapsedMilliseconds -gt 5000){throw 'Stalled input renewed or escaped its original budget'}
$cancel=[Threading.CancellationTokenSource]::new();$cancel.CancelAfter(100)
try{$age.Restart();$refused=$false;try{$null=Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{} -Cancellation $cancel.Token}catch{$refused=$_.Exception.Message -match 'cancel'};if(-not $refused -or $age.ElapsedMilliseconds -gt 2000){throw 'Cancellation failed'}}finally{$cancel.Dispose()}
[IO.File]::WriteAllText($worker,"import {spawn} from 'node:child_process';import fs from 'node:fs';let s='';process.stdin.on('data',b=>s+=b);process.stdin.on('end',()=>{const p=JSON.parse(s);const c=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{detached:true,stdio:['ignore','inherit','inherit']});fs.writeFileSync(p.marker,String(c.pid));process.exit(0);});")
$marker=Join-Path '${literal(dir)}' 'child.pid'
$age.Restart();$refused=$false;try{$null=Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{marker=$marker}}catch{$refused=$_.Exception.Message -match 'timed out'}
if(-not $refused -or $age.ElapsedMilliseconds -gt 5000){throw 'Child lifetime escaped operation budget'}
$ownedId=[int]([IO.File]::ReadAllText($marker));Start-Sleep -Milliseconds 100
if(Get-Process -Id $ownedId -ErrorAction SilentlyContinue){throw 'Owned pipe holder survived job cleanup'}
[IO.File]::WriteAllText($worker,"process.stdin.resume();process.stdin.on('end',()=>process.stdout.write(JSON.stringify({value:17})));")
if((Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{}).value -ne 17){throw 'Normal worker result changed'}
[IO.File]::WriteAllText($worker,"let s='';process.stdin.on('data',b=>s+=b);process.stdin.on('end',()=>process.stdout.write(JSON.stringify({value:JSON.parse(s).text})));")
$priorEncoding=[Console]::InputEncoding
try{
 foreach($encoding in @([Text.Encoding]::GetEncoding(1252),[Text.Encoding]::Unicode)){
  [Console]::InputEncoding=$encoding
  $unicode=([string][char]0xE9)+([string][char]0x6F22)+[char]::ConvertFromUtf32(0x1F680)
  if((Invoke-HyperWatchCollectorWorker -Operation VaultStatus -Payload @{text=$unicode}).value -cne $unicode){throw 'Unicode stdin identity differs'}
 }
}finally{[Console]::InputEncoding=$priorEncoding}
'PASS_STDERR_ACQUISITION_BOUND'
`);
 const env={...process.env,PSModulePath:path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/Modules')};
 const run=await execute(ps,['-NoProfile','-NonInteractive','-File',fixture],{timeout:35000,env});
 assert.match(run.stdout,/PASS_STDERR_ACQUISITION_BOUND/);
 }finally{await fs.rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

