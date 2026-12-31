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
test('signed package closure signs and verifies the new Collector DLL without requiring a real key',{skip:process.platform!=='win32',timeout:15000},async()=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-signing-closure-'));
 const ps=path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/powershell.exe');
 try{
 const fixture=path.join(dir,'verify.ps1');
 await fs.writeFile(fixture,`$ErrorActionPreference='Stop'
function Body($node){$text=$node.Extent.Text;return $text.Substring(1,$text.Length-2)}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile('${literal(path.resolve('scripts/Build-HyperWatchPackage.ps1'))}',[ref]$null,[ref]$errors)
if($errors){throw 'Builder parse failed'}
$sign=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -ceq '$SigningCertificate' -and $n.Clauses[0].Item2.Extent.Text.Contains('$BridgeDestination')},$true))
if($sign.Count -ne 1){throw 'Ambiguous executable signing closure'}
$script:signed=New-Object System.Collections.Generic.List[string]
function Set-HyperWatchAuthenticodeSignature($Path,$Certificate){$script:signed.Add($Path)}
$SigningCertificate=$true;$BridgeDestination='bridge.dll';$ServiceHostDestination='service.exe';$GatewayOwnerDestination='owner.dll';$GatewayConfigurationDestination='configuration.exe';$CollectorProcessDestination='collector.dll'
. ([ScriptBlock]::Create((Body $sign[0].Clauses[0].Item2)))
if(-not $signed.Contains('collector.dll')){throw 'Collector executable was omitted from signing'}
$ast=[Management.Automation.Language.Parser]::ParseFile('${literal(path.resolve('scripts/Test-HyperWatchPackage.ps1'))}',[ref]$null,[ref]$errors)
if($errors){throw 'Verifier parse failed'}
$verify=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -ceq '$manifestSigningRequired -or $RequireSignedPayload'},$true))
if($verify.Count -ne 1){throw 'Ambiguous required signature closure'}
function Get-AuthenticodeSignature {
 [CmdletBinding()] param([Parameter(Mandatory)][string]$LiteralPath)
 return [pscustomobject]@{Status=if($LiteralPath.EndsWith('HyperWatch.CollectorProcess.dll')){'NotSigned'}else{'Valid'};SignerCertificate=[pscustomobject]@{Thumbprint='fixture'}}
}
$manifest=[pscustomobject]@{packageVersion='1.3.9';signing=[pscustomobject]@{signed=$true;certificateThumbprint='fixture'}}
$manifestSigningRequired=$true;$RequireSignedPayload=$true;$root='${literal(dir)}'
$refused=$false;try{. ([ScriptBlock]::Create((Body $verify[0].Clauses[0].Item2)))}catch{$refused=$_.Exception.Message.Contains('HyperWatch.CollectorProcess.dll')}
if(-not $refused){throw 'Unsigned Collector executable escaped signed-package verification'}
$manifest.packageVersion='1.3.5'
. ([ScriptBlock]::Create((Body $verify[0].Clauses[0].Item2)))
'PASS_REQUIRED_SIGNATURE_CLOSURE_NO_KEYS'
`);
 const env={...process.env,PSModulePath:path.join(process.env.WINDIR,'System32/WindowsPowerShell/v1.0/Modules')};
 const result=await execute(ps,['-NoProfile','-NonInteractive','-File',fixture],{timeout:10000,env});assert.match(result.stdout,/PASS_REQUIRED_SIGNATURE_CLOSURE_NO_KEYS/);
 }finally{await fs.rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

