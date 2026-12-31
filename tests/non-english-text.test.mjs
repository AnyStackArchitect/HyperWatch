// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Paths, account names and passwords cross from one program to another as text.
// Each side here is the shipped one; only the remote host and Windows accounts are replaced.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {asciiJson} from '../src/ascii-json.mjs';
import {execPowerShellWithInput} from '../src/collector.mjs';

const run=promisify(execFile);
const windows={skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1':false,timeout:120000};
// Letters inside and outside the usual console code pages, and one above U+FFFF.
const letters='Büro Łódź Мониторинг 監視 §€ \u{1F5A5}';
const repository=new URL('../',import.meta.url);
// Windows PowerShell reads a script without this mark in the ANSI code page.
const script=(folder,name,text)=>fs.writeFile(path.join(folder,name),'\ufeff'+text);
const shipped=(folder,name,to=folder)=>fs.copyFile(new URL(name,repository),path.join(to,path.basename(name)));

async function fixture(t){
  const folder=await fs.mkdtemp(path.join(os.tmpdir(),'hw-text-Überwachung-'));
  t.after(()=>fs.rm(folder,{recursive:true,force:true,maxRetries:20,retryDelay:100}));
  return folder;
}

test('ASCII JSON keeps every letter',()=>{
  for(const value of [letters,'\ud800','line\nbreak "quoted" \\ \u007f\u0080']){
    const text=asciiJson({value});
    assert.match(text,/^[\x00-\x7f]*$/);
    assert.equal(JSON.parse(text).value,value);
  }
});

test('names from a standalone host arrive unchanged',windows,async t=>{
  const folder=await fixture(t);
  await script(folder,'HyperWatch.StandaloneSession.psm1',`
function Read-HyperWatchTransientCredential([switch]$Required){}
function Open-HyperWatchStandaloneSession($ComputerName,$Credential){
    if($ComputerName -ceq 'refused'){throw 'No access to ${letters}'}
    [pscustomobject]@{Session=$null;Transport='https';TrustedHostsUsed=$false}
}
function Invoke-Command($Session,$FilePath){[pscustomobject]@{ok=$true;name='${letters}'}}
Export-ModuleMember -Function *
`);
  for(const name of ['Get-HyperWatchStandaloneSnapshot.ps1','Test-HyperWatchStandaloneAccess.ps1']){
    await shipped(folder,'collector/'+name);
    const {stdout}=await execPowerShellWithInput(path.join(folder,name),['-ComputerName','fixture']);
    assert.equal(JSON.parse(stdout).name,letters,name);
  }
  const {stdout}=await execPowerShellWithInput(path.join(folder,'Test-HyperWatchStandaloneAccess.ps1'),['-ComputerName','refused']);
  assert.equal(JSON.parse(stdout).checks[0].detail,'No access to '+letters);
});

test('a stored credential reaches the standalone session unchanged',windows,async t=>{
  const folder=await fixture(t);
  await shipped(folder,'collector/HyperWatch.StandaloneSession.psm1');
  await script(folder,'read.ps1',`param([string]$ComputerName,[switch]$CredentialFromStdin)
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.StandaloneSession.psm1') -Force
$credential=Read-HyperWatchTransientCredential -Required
$units={param($text)($text.ToCharArray()|ForEach-Object{[int]$_}) -join ' '}
[pscustomobject]@{username=(& $units $credential.UserName);password=(& $units $credential.GetNetworkCredential().Password)}|ConvertTo-Json -Compress
`);
  const units=text=>text.split('').map(unit=>unit.charCodeAt(0)).join(' ');
  for(const [username,password] of [['HOST\\fixture','Fixture-1'],['HOST\\Müller','Fixture-'+letters]]){
    const {stdout}=await execPowerShellWithInput(path.join(folder,'read.ps1'),['-ComputerName','fixture'],{username,password});
    const got=JSON.parse(stdout);
    assert.ok(got.username===units(username)&&got.password===units(password),'The credential was changed on its way.');
  }
});

test('PowerShell reads the paths of the lifecycle command unchanged',windows,async t=>{
  const folder=await fixture(t),data=path.join(folder,letters.replace(/[^\p{L} ]/gu,'').trim());
  await fs.mkdir(data);
  await script(folder,'read.ps1',`param($Node,$Lifecycle,$Expected)
$status=& $Node $Lifecycle status|ConvertFrom-Json
if($LASTEXITCODE -ne 0){exit 3}
if($status.dataDir -cne $Expected -or -not(Test-Path -LiteralPath $status.dataDir -PathType Container)){throw 'The data folder was changed on its way.'}
`);
  await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(folder,'read.ps1'),
    process.execPath,path.resolve('scripts/hyperwatch-lifecycle.mjs'),data],{windowsHide:true,env:{...process.env,HYPERWATCH_DATA_DIR:data}});
});

test('the Setup assessment reports paths that every code page decodes',windows,async t=>{
  const folder=await fixture(t),scripts=path.join(folder,'scripts');
  await fs.mkdir(scripts);
  await shipped(folder,'package.json');
  await shipped(folder,'scripts/Test-HyperWatchSetupPrerequisites.ps1',scripts);
  await script(scripts,'HyperWatch.Publication.psm1','');
  await script(scripts,'HyperWatch.SetupPrerequisites.psm1',`
function Get-HyperWatchSetupActionState{[pscustomobject]@{state='resume';resumePlan=[pscustomobject]@{iisSitePath='D:\\${letters}'}}}
function Get-HyperWatchSetupPrerequisiteAssessment{[pscustomobject]@{ok=$true;checks=@([pscustomobject]@{current='D:\\${letters}'})}}
Export-ModuleMember -Function *
`);
  for(const mode of [['-ActionStateOnly'],[]]){
    const {stdout}=await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
      path.join(scripts,'Test-HyperWatchSetupPrerequisites.ps1'),...mode],{windowsHide:true,encoding:'latin1'});
    const result=JSON.parse(stdout);
    assert.equal(result.actionState.resumePlan.iisSitePath,'D:\\'+letters);
    if(!mode.length)assert.equal(result.assessment.checks[0].current,'D:\\'+letters);
  }
});

test('the launcher reads the configuration unchanged, with and without a mark',windows,async t=>{
  // Setup rewrites the file without a mark when it removes the gateway for Repair, Restore or Uninstall.
  const folder=await fixture(t),value='D:\\'+letters;
  await shipped(folder,'scripts/HyperWatch.Config.psm1');
  await script(folder,'read.ps1',`param($Node,$Config)
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Config.psm1') -Force
Import-HyperWatchLiteralEnvConfig -Path $Config|Out-Null
& $Node -e "process.stdout.write(Buffer.from(process.env.HYPERWATCH_DATA_DIR).toString('hex'))"
`);
  for(const mark of ['','\ufeff']){
    const config=path.join(folder,'hyperwatch.env.ps1');
    await fs.writeFile(config,mark+`$env:HYPERWATCH_DATA_DIR = '${value}'\r\n`);
    const {stdout}=await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(folder,'read.ps1'),
      process.execPath,config],{windowsHide:true});
    assert.equal(Buffer.from(stdout.trim(),'hex').toString('utf8'),value,mark?'with a mark':'without a mark');
  }
});

test('every script reads the configuration as UTF-8',async()=>{
  let reads=0;
  for(const name of await fs.readdir('scripts')){
    if(!/\.psm?1$/.test(name))continue;
    const text=await fs.readFile(path.join('scripts',name),'utf8');
    if(!/hyperwatch\.env\.ps1|Literal\w*Config/.test(text))continue;
    for(const [read] of text.matchAll(/Get-Content (?:-LiteralPath )?\$(?:Path|config(?:Path)?)\b[^)\r\n]*/gi)){
      assert.match(read,/-Encoding UTF8\b/,name+': '+read);reads+=1;
    }
  }
  assert.ok(reads>=7,String(reads));
});

test('every JSON record is read with a named encoding',async()=>{
  // Setup writes its records as UTF-8 without a mark, which Get-Content reads in the ANSI code page.
  // Only package metadata, which holds no paths or names of the host, may leave the encoding out.
  let records=0;
  for(const folder of ['scripts','collector'])for(const name of await fs.readdir(folder)){
    if(!/\.psm?1$/.test(name))continue;
    for(const [read] of (await fs.readFile(path.join(folder,name),'utf8')).matchAll(/Get-Content\b[^|\r\n]*\|\s*ConvertFrom-Json/g)){
      if(/package|manifest|release|source-sha256/i.test(read))continue;
      assert.match(read,/-Encoding UTF8\b/,name+': '+read);records+=1;
    }
  }
  assert.ok(records>20);
});
