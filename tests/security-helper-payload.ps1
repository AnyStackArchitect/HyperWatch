# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Start-HyperWatchHostHelper.ps1'),[ref]$tokens,[ref]$errors)
$definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-HyperWatchAccessPayload'},$true)
Invoke-Expression $definition.Extent.Text
$result=Assert-HyperWatchAccessPayload ([pscustomobject]@{}) @() @()
if($null -eq $result){throw 'Empty allowed payload was not returned.'}
try{$null=Assert-HyperWatchAccessPayload ([pscustomobject]@{path='C:\malicious'}) @() @();throw 'Unknown backup payload field accepted'}catch{if($_.Exception.Message -notmatch 'unsupported property'){throw}}
try{$null=Assert-HyperWatchAccessPayload ([pscustomobject]@{}) @('principal') @('principal');throw 'Missing required field accepted'}catch{if($_.Exception.Message -notmatch 'missing required property'){throw}}
Write-Host 'Empty privileged helper payload validation passed.'
