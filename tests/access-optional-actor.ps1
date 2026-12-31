# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([string]$AccessSource=(Join-Path $PSScriptRoot '..\scripts\Manage-HyperWatchAccessGroups.ps1'))
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($AccessSource,[ref]$tokens,[ref]$errors)
$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-AccessRequest'},$true)
if($errors.Count -or -not $definition){throw 'Access request reader could not be loaded'}
. ([scriptblock]::Create($definition.Extent.Text))
function Decode([string]$Json){
    $script:RequestJsonBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Json))
    Read-AccessRequest
}
$request=Decode '{"role":"Admin","memberSid":"S-1-5-21-1-2-3-1001"}'
if([string]$request.actorSid -ne '' -or $request.memberSid -ne 'S-1-5-21-1-2-3-1001'){throw 'Missing optional actor SID broke the removal request'}
$request=Decode '{"role":"Admin","memberSid":"S-1-5-21-1-2-3-1001","actorSid":"S-1-5-21-1-2-3-1002"}'
if($request.actorSid -ne 'S-1-5-21-1-2-3-1002'){throw 'Authenticated actor SID was changed'}
$request=Decode '{"role":"Admin","actorSid":null}'
if([string]$request.actorSid -ne ''){throw 'Null optional actor was not usable under StrictMode'}
# Host Helper StatusMembers transports an explicit empty object. Under native
# PowerShell 5.1 StrictMode an empty Properties collection has no .Name member.
$request=Decode '{}'
if($null -eq $request -or [string]$request.actorSid -ne ''){throw 'Empty Host Helper status payload broke native StrictMode'}
$script:RequestJsonBase64=''
if($null -ne (Read-AccessRequest)){throw 'Missing optional request no longer supports status mode'}
foreach($json in @('[]','"not an object"')){
    $rejected=$false;try{Decode $json|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw 'Non-object access request was accepted'}
}
$script:RequestJsonBase64='bad!'
$rejected=$false;try{Read-AccessRequest|Out-Null}catch{$rejected=$true}
if(-not $rejected){throw 'Malformed request encoding was accepted'}
@{verdict='PASS';cases=8;nativeStrictMode=$true;machineAccountsTouched=$false}|ConvertTo-Json -Compress
