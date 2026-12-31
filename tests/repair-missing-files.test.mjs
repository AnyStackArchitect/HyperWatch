// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';

// Microsoft Defender can remove a program file of an installed HyperWatch. The
// services end without it, and both Repair and Uninstall need it themselves.
test('Setup puts back exactly the program files that are missing',{skip:process.platform!=='win32',timeout:60000},async()=>{
  const fixture=await fs.mkdtemp(path.join(os.tmpdir(),'hw-missing-files-'));
  try{
    const script=String.raw`
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=$env:HW_FIXTURE;$package=Join-Path $root 'download\package';$install=Join-Path $root 'installed\application'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile([IO.Path]::GetFullPath('scripts/Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup does not parse.'}
foreach($name in 'Test-PathWithin','Restore-HyperWatchMissingFiles'){
  . ([scriptblock]::Create($ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true).Extent.Text))
}
Import-Module ([IO.Path]::GetFullPath('scripts/HyperWatch.Offline.psm1')) -Force
# The real check needs an elevated administrator. Here it records what is there.
$script:checks=@();$script:refuse=$false
function Assert-HyperWatchInstalledExecutionTrust([string]$Path){
  $script:checks+=($Path+'|'+(Test-Path -LiteralPath (Join-Path $install $service)))
  if($script:refuse){throw 'Installed execution path is mutable by an untrusted principal.'}
}
function Write-File([string]$Path,[string]$Text){$null=[IO.Directory]::CreateDirectory((Split-Path -Parent $Path));[IO.File]::WriteAllText($Path,$Text)}
function Assert($Value,[string]$Message){if(-not $Value){throw $Message}}
$service='runtime/service/HyperWatch.ServiceHost.exe'
$paths=$service,'scripts/Manage-HyperWatchServices.ps1','src/deep/one.mjs','docs/README.md','HyperWatch-Setup.exe','config/example.txt','runtime/../../outside.txt'
foreach($path in $paths){Write-File (Join-Path $package $path) ('content of '+$path)}
$list=@(foreach($path in $paths){@{path=$path;sha256=(Get-FileHash -LiteralPath (Join-Path $package $path)).Hash.ToLowerInvariant();bytes=1}})
function Reset-Install{
  if(Test-Path -LiteralPath $install){Remove-Item -LiteralPath $install -Recurse -Force}
  foreach($path in $paths[0..3]){Write-File (Join-Path $install $path) ('content of '+$path)}
  Write-File (Join-Path $install 'PACKAGE-MANIFEST.json') (@{files=$list}|ConvertTo-Json -Depth 4)
  $script:checks=@()
}
function Get-Definitions{try{@(Get-HyperWatchServiceDefinitions -InstallPath $install).Count}catch{$_.Exception.Message}}

Reset-Install
Assert (-not @(Restore-HyperWatchMissingFiles $package $install).Count -and -not $checks.Count) 'A complete installation is not left alone.'
Remove-Item -LiteralPath (Join-Path $install $service)
Remove-Item -LiteralPath (Join-Path $install 'src') -Recurse
Write-File (Join-Path $install 'docs/README.md') 'changed on this server'
Assert ((Get-Definitions) -ceq 'HyperWatch Windows service host is missing. Choose Repair in Setup from the package that installed HyperWatch to put it back.') 'The refusal does not say what helps.'
$back=@(Restore-HyperWatchMissingFiles $package $install)
Assert ($back.Count -eq 2 -and $back[0] -ceq [IO.Path]::GetFullPath((Join-Path $install $service)) -and $back[1] -clike '*\src\deep\one.mjs') ('Put back: '+($back -join ', '))
Assert ($checks.Count -eq 1 -and $checks[0] -ceq ($install+'|False')) ('The folder is not checked once before the first file: '+($checks -join ', '))
foreach($path in $service,'src/deep/one.mjs'){Assert ([IO.File]::ReadAllText((Join-Path $install $path)) -ceq ('content of '+$path)) "Wrong content: $path"}
Assert ([IO.File]::ReadAllText((Join-Path $install 'docs/README.md')) -ceq 'changed on this server') 'A file that is there was replaced.'
foreach($path in 'HyperWatch-Setup.exe','config'){Assert (-not (Test-Path -LiteralPath (Join-Path $install $path))) "Not an installed file: $path"}
Assert (Test-Path -LiteralPath (Join-Path $root 'download\outside.txt')) 'The file outside the package is missing in this test.'
Assert (-not (Test-Path -LiteralPath (Join-Path $root 'installed\outside.txt'))) 'A file outside the installation was written.'
Assert ((Get-Definitions) -eq 3) 'The services are still not recognized.'

# Nothing is written into a folder that somebody else can change.
Reset-Install;Remove-Item -LiteralPath (Join-Path $install $service);$script:refuse=$true;$message=''
try{$null=Restore-HyperWatchMissingFiles $package $install}catch{$message=$_.Exception.Message}
$script:refuse=$false
Assert ($message -clike '*mutable by an untrusted principal*' -and -not (Test-Path -LiteralPath (Join-Path $install $service))) 'An unsafe folder was written to.'

# A package of another build holds another file.
Write-File (Join-Path $package $service) 'another build'
Assert (-not @(Restore-HyperWatchMissingFiles $package $install).Count -and -not (Test-Path -LiteralPath (Join-Path $install $service))) 'A file of another build was put back.'
Remove-Item -LiteralPath (Join-Path $package $service)
Assert (-not @(Restore-HyperWatchMissingFiles $package $install).Count) 'A file that the package lacks was put back.'
foreach($text in $null,'{"files":','{}'){
  Remove-Item -LiteralPath (Join-Path $install 'PACKAGE-MANIFEST.json') -ErrorAction SilentlyContinue
  if($text){Write-File (Join-Path $install 'PACKAGE-MANIFEST.json') $text}
  Assert (-not @(Restore-HyperWatchMissingFiles $package $install).Count) 'An unreadable list must leave the decision to the later checks.'
}
'PASS'
`;
    const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',script],{encoding:'utf8',timeout:50000,env:{...process.env,HW_FIXTURE:fixture}});
    assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
    assert.equal(result.stdout.trim(),'PASS');
  }finally{await fs.rm(fixture,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('Repair and Uninstall put them back before the first step that needs them',async()=>{
  const setup=(await fs.readFile('scripts/Setup-HyperWatch.ps1','utf8')).replaceAll('\r\n','\n');
  const calls=[...setup.matchAll(/\$putBack=@\(Restore-HyperWatchMissingFiles \$SourcePath \$InstallPath\)/g)].map((match)=>match.index);
  assert.equal(calls.length,2);
  const [repair,uninstall]=calls;
  assert.ok(setup.slice(0,repair).endsWith("\n    if($Action -ceq 'Repair'){"));
  // Repair has proven the version, and that no Uninstall has begun.
  assert.ok(repair>setup.indexOf('An earlier Uninstall stopped before it finished'));
  assert.ok(repair>setup.indexOf('SETUP_UNSUPPORTED_INSTALLED_VERSION'));
  assert.ok(repair<setup.indexOf('if($managedMaintenance){\n    Import-Module'));
  // An Uninstall that already removed the services goes on without the files.
  assert.ok(setup.slice(0,uninstall).endsWith('\n        if(@(Get-Service -Name HyperWatchCore,HyperWatchCollector,HyperWatchHostHelper -ErrorAction SilentlyContinue).Count){\n            '));
  assert.ok(uninstall>setup.indexOf("if($Action -eq 'Uninstall' -and -not $CleanupFailedInstall){"));
  assert.ok(uninstall<setup.indexOf('Remove-HyperWatchStagedGatewayPackage -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath)){'));
  // Each use of the services comes later, and the log names the files.
  assert.ok(uninstall<setup.indexOf('Resolve-HyperWatchDisabledServices -InstallPath $InstallPath'));
  assert.ok(setup.indexOf('foreach($file in $putBack){Write-Host')>setup.indexOf('Start-Transcript -Path $LogPath'));
});
