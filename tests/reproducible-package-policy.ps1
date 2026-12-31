# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'scripts\HyperWatch.ReproduciblePackage.psm1') -Force
$root=Join-Path $env:TEMP ('hw-repro-policy-'+[Guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($root)|Out-Null;$pass=$false
try{
 $time=Get-HyperWatchBuildTime '1793194763';if($time.Kind -ne [DateTimeKind]::Utc){throw 'Source timestamp must be UTC'}
 if((Get-HyperWatchZipTime ([DateTime]'1970-01-01T00:00:00Z')).ToString('yyyyMMddHHmmss') -cne '19800101000000' -or (Get-HyperWatchZipTime ([DateTime]'2200-01-01T00:00:00Z')).ToString('yyyyMMddHHmmss') -cne '21071231235958' -or (Get-HyperWatchZipTime $time).Second % 2){throw 'ZIP timestamp policy differs'}
 foreach($invalid in @('','-1','1e3','text')){$refused=$false;try{$null=Get-HyperWatchBuildTime $invalid}catch{$refused=$true};if(-not $refused){throw 'Invalid source timestamp admitted'}}
 if(((Get-HyperWatchOrdinalNames @('z','a','Z','A')) -join ',') -cne 'A,Z,a,z'){throw 'Ordinal name order differs'}
 $builderAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'scripts\Build-HyperWatchPackage.ps1'),[ref]$null,[ref]$null)
 $sort=@($builderAst.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Sort-HyperWatchPackageNames'},$true));if($sort.Count -ne 1){throw 'Actual builder inventory sort not found'}
 . ([scriptblock]::Create($sort[0].Extent.Text));$Reproducible=$true
 if(((@('fooA','foo\child','A','z')|Sort-HyperWatchPackageNames) -join ',') -cne 'A,foo/child,fooA,z'){throw 'Actual builder inventory is not ordinal over normalized relative names'}
 $writers=@($builderAst.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Compress-Archive','Write-HyperWatchCanonicalArchive')},$true)|ForEach-Object {$_.GetCommandName()})
 if(($writers -join ',') -cne 'Write-HyperWatchCanonicalArchive'){throw 'Every build must write its ZIP with portable entry names'}
 $archives=@();foreach($leaf in @('first source','second-source')){
  $stage=Join-Path $root $leaf;[IO.Directory]::CreateDirectory((Join-Path $stage 'empty'))|Out-Null;[IO.Directory]::CreateDirectory((Join-Path $stage 'folder'))|Out-Null
  foreach($name in @('z.txt','A.txt','folder\b.txt')){$file=Join-Path $stage $name;[IO.File]::WriteAllText($file,'same payload');[IO.File]::SetLastWriteTimeUtc($file,$time.AddDays($(if($leaf -ceq 'first source'){1}else{5})))}
  $zip=Join-Path $root ($leaf+'.zip');Write-HyperWatchCanonicalArchive $stage $zip $time;$archives+=,$zip
 }
 if((Get-FileHash -LiteralPath $archives[0]).Hash -cne (Get-FileHash -LiteralPath $archives[1]).Hash){throw 'Canonical ZIP bytes depend on source root/mtime'}
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $zip=[IO.Compression.ZipFile]::OpenRead($archives[0]);try{
  if(($zip.Entries.FullName -join ',') -cne 'A.txt,empty/,folder/,folder/b.txt,z.txt'){throw 'Archive layout/order differs'}
  # DOS ZIP fields contain no UTC offset. Compare their stored wall-clock ticks,
  # independent of the local offset .NET attaches when reading the same fields.
  foreach($entry in $zip.Entries){if($entry.LastWriteTime.DateTime.Ticks -ne (Get-HyperWatchZipTime $time).DateTime.Ticks -or $entry.ExternalAttributes -ne $(if($entry.FullName.EndsWith('/')){16}else{32})){throw 'Canonical ZIP metadata differs'}}
 }finally{$zip.Dispose()}
 $before=(Get-FileHash -LiteralPath $archives[0]).Hash;$refused=$false;try{Write-HyperWatchCanonicalArchive $stage $archives[0] $time}catch{$refused=$true};if(-not $refused -or (Get-FileHash -LiteralPath $archives[0]).Hash -cne $before){throw 'Existing archive not preserved'}
 $refused=$false;try{Write-HyperWatchCanonicalArchive $stage (Join-Path $stage 'inside.zip') $time}catch{$refused=$true};if(-not $refused -or (Test-Path -LiteralPath (Join-Path $stage 'inside.zip'))){throw 'Archive-inside-stage admitted'}
 foreach($mode in @('signing','missing-inputs')){
  $output=Join-Path $root ('never-create-'+$mode);$refused=$false
  try{if($mode -ceq 'signing'){& (Join-Path $repo 'scripts\Build-HyperWatchPackage.ps1') -Reproducible -RequireSigning -OutputDirectory $output}else{& (Join-Path $repo 'scripts\Build-HyperWatchPackage.ps1') -Reproducible -OutputDirectory $output}}catch{$refused=$true}
  if(-not $refused -or (Test-Path -LiteralPath $output)){throw 'Invalid reproducible mode performed filesystem work'}
 }
 $bad=Join-Path $root 'bad-inputs.json';[IO.File]::WriteAllText($bad,'{}');$refused=$false;try{$null=Get-HyperWatchCompilerInputs $bad ('a'*64)}catch{$refused=$true};if(-not $refused){throw 'Incorrect toolchain digest admitted'}
 $untrusted=Join-Path $root 'untrusted-compiler.json'
 @{schema=1;requiredPowerShellEdition='Desktop';requiredPowerShellMajor=5;clrVersion=[Environment]::Version.ToString();targetFramework='v4.8';compilerRoot=$root;referenceRoot=$root}|ConvertTo-Json|Set-Content -LiteralPath $untrusted -Encoding UTF8
 $refused=$false;try{$null=Get-HyperWatchCompilerInputs $untrusted (Get-FileHash -LiteralPath $untrusted).Hash.ToLowerInvariant()}catch{$refused=$_.Exception.Message -match 'fixed installed vendor roots'}
 if(-not $refused){throw 'A caller-pinned user-writable compiler root bypassed installed-root admission'}
 $fake=@{compiler='never-invoke-fixture-compiler';references=(New-Object 'System.Collections.Generic.Dictionary[string,string]');defaults=@()}
 $compiler=New-HyperWatchPinnedCompiler $fake $root (Join-Path $root 'stage')
 foreach($flag in @('@unreviewed.rsp','/deterministic-','-deterministic-','/langversion:latest','/pathmap:fixture=other','/lib:fixture','/analyzer:fixture.dll','/analyzerconfig:fixture','/warnaserror-')){
  $refused=$false;try{& $compiler $flag}catch{$refused=$_.Exception.Message -match 'fixed reproducible compiler switches'}
  if(-not $refused){throw 'A caller could override the fixed compiler profile'}
 }
 $refused=$false;try{& $compiler '/r:unreviewed.dll'}catch{$refused=$_.Exception.Message -match 'Unpinned compiler reference'};if(-not $refused){throw 'Short reference alias bypassed input admission'}
 $environment=Get-HyperWatchPackagingEnvironment
 if(($environment|ConvertTo-Json -Depth 6 -Compress) -cne ((Get-HyperWatchPackagingEnvironment)|ConvertTo-Json -Depth 6 -Compress) -or $environment.implementations.Count -lt 7){throw 'Actual package implementation record is incomplete or unstable'}
 foreach($implementation in $environment.implementations){if($implementation.Keys.Count -ne 2 -or $implementation.sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Package implementation record leaked paths or omitted a digest'}}
 $pass=$true;'PASS: actual canonical ZIP/time/order/freshness and reproducible input/signing refusal policies.'
}finally{
 if($pass){$resolved=[IO.Path]::GetFullPath($root);$parent=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')+'\';if(-not $resolved.StartsWith($parent,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'hw-repro-policy-*'){throw 'Cleanup target escaped owned fixture'};Remove-Item -LiteralPath $resolved -Recurse -Force}else{Write-Output ('Preserved failed component fixture: '+$root)}
}
