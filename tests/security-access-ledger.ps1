# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Manage-HyperWatchAccessGroups.ps1'),[ref]$tokens,[ref]$errors)
$definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-LedgerRecords'},$true)
Invoke-Expression $definition.Extent.Text
$Definitions=@(
    [pscustomobject]@{role='Admin';name='HyperWatch Administrators'},
    [pscustomobject]@{role='Operator';name='HyperWatch Operators'},
    [pscustomobject]@{role='Reader';name='HyperWatch Readers'}
)
function Get-Fixture([string[]]$Sids){
    return [pscustomobject]@{groups=@(for($i=0;$i-lt3;$i++){[pscustomobject]@{role=$Definitions[$i].role;name=$Definitions[$i].name;sid=$Sids[$i]}})}
}
function Expect-Rejection($State,[string]$Pattern){
    try{$null=Get-LedgerRecords $State;throw 'Forged ledger was accepted'}catch{if($_.Exception.Message -notmatch $Pattern){throw}}
}
Expect-Rejection (Get-Fixture @('S-1-5-32-545','S-1-5-32-544','S-1-5-32-555')) 'built-in or system'
Expect-Rejection (Get-Fixture @('S-1-5-21-100-200-300-1001','S-1-5-21-100-200-300-1001','S-1-5-21-100-200-300-1003')) 'distinct SIDs'
$valid=Get-LedgerRecords (Get-Fixture @('S-1-5-21-100-200-300-1001','S-1-5-21-100-200-300-1002','S-1-5-21-100-200-300-1003'))
if(@($valid).Count-ne3){throw 'Valid distinct SAM groups were rejected.'}
Write-Host 'Access ledger SID isolation fixtures passed.'
