// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile),literal=v=>v.replaceAll("'","''");
test('validator contains a detached descendant after root exit and preserves an unrelated sentinel',{skip:process.platform!=='win32',timeout:120000},async()=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-validation-owned-'));
 const ps=path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe');
 try{
 const child=path.join(dir,'child.mjs'),marker=path.join(dir,'owned.pid'),nonce=path.basename(dir);
 await fs.writeFile(child,`import fs from 'node:fs';import {spawn} from 'node:child_process';const c=spawn(process.execPath,['-e',${JSON.stringify('setTimeout(()=>{},120000) // '+nonce)}],{detached:true,stdio:'ignore'});fs.writeFileSync(process.argv[2],String(c.pid));c.unref();process.exit(0);`);
 const script=path.join(dir,'verify.ps1');
 await fs.writeFile(script,`$ErrorActionPreference='Stop'
Import-Module '${literal(path.resolve('scripts/HyperWatch.Validation.psm1'))}' -Force
$node='${literal(process.execPath)}';$marker='${literal(marker)}';$sentinel=$null
try{
 $sentinel=Start-Process -FilePath $node -ArgumentList @('-e','"setTimeout(()=>{},120000)"') -PassThru -WindowStyle Hidden
 $entry=Invoke-HyperWatchValidationCheck -Name 'detached' -Executable $node -Arguments @('${literal(child)}',$marker) -Source '${literal(dir)}' -Output '${literal(dir)}' -TimeoutSeconds 8
 if($entry.status -cne 'FAIL' -or $entry.reason -cne 'OWNED_DESCENDANTS' -or -not $entry.cleanupConfirmed){throw 'Detached descendant was called completed work'}
 $owned=[int]([IO.File]::ReadAllText($marker))
 # Windows can list a terminated process for a moment while it frees its memory.
 $left=Get-Process -Id $owned -ErrorAction SilentlyContinue
 if($left -and -not $left.WaitForExit(10000)){throw 'Owned descendant survived'}
 if($sentinel.HasExited){throw 'Unrelated sentinel was terminated'}
 $launcher='${literal(path.join(dir,'launcher.mjs'))}'
 [IO.File]::WriteAllText($launcher,"import {spawn} from 'node:child_process';const c=spawn(process.execPath,['-e','setTimeout(()=>{},250)'],{detached:true,stdio:'ignore'});c.unref();process.exit(0);")
 $short=Invoke-HyperWatchValidationCheck -Name 'settling-launcher' -Executable $node -Arguments @($launcher) -Source '${literal(dir)}' -Output '${literal(dir)}' -TimeoutSeconds 60
 if($short.status -cne 'PASS' -or -not $short.cleanupConfirmed){throw 'A short-lived launcher tree was failed before its original deadline'}
 $refused=$false
 try{$null=[HyperWatch.Processes.OwnedProcess]::Start($node,'--version','${literal(path.join(dir,'missing-cwd'))}','${literal(path.join(dir,'failure.log'))}','${literal(path.join(dir,'failure.stderr'))}')}
 catch{$refused=$_.Exception.InnerException.Message -ceq 'VALIDATION_PROCESS_CREATE'}
 if(-not $refused){throw 'Failed native creation lost its original failure or cleanup'}
 'PASS_OWNED_TREE_ONLY'
}finally{
 if(Test-Path -LiteralPath $marker){
  $owned=[int]([IO.File]::ReadAllText($marker));$facts=Get-CimInstance Win32_Process -Filter ('ProcessId='+$owned)
  if($facts -and $facts.ExecutablePath -ieq $node -and $facts.CommandLine.Contains('${literal(nonce)}')){Stop-Process -Id $owned -Force}
 }
 if($sentinel){if(-not $sentinel.HasExited){$sentinel.Kill();$null=$sentinel.WaitForExit(1000)};$sentinel.Dispose()}
}
`);
 const env={...process.env,PSModulePath:path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/Modules')};
 const result=await execute(ps,['-NoProfile','-NonInteractive','-File',script],{timeout:100000,env});assert.match(result.stdout,/PASS_OWNED_TREE_ONLY/);
 }finally{await fs.rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

