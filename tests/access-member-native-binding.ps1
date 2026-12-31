# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Manage-HyperWatchAccessGroups.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Access manager parse failed.'}
$definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Remove-VerifiedMember'},$true)
if(-not $definition){throw 'Production removal function missing.'}
. ([scriptblock]::Create($definition.Extent.Text))
function Principal([string]$Name,[string]$Sid){
    $native=[Microsoft.PowerShell.Commands.LocalPrincipal]::new($Name)
    $native.SID=[Security.Principal.SecurityIdentifier]::new($Sid)
    return $native
}
$wanted=Principal 'FIXTURE\Reader' 'S-1-5-21-1-2-3-1001'
$other=Principal 'FIXTURE\Other' 'S-1-5-21-1-2-3-1002'
$script:members=@($wanted,$other);$script:calls=0;$script:retain=$false
function Get-LocalGroupMember {[CmdletBinding()]param([string]$Group) if($Group -ne 'FixtureOwned'){throw 'Wrong group'};return $script:members}
function Remove-LocalGroupMember {
    [CmdletBinding()]param([string]$Group,[Microsoft.PowerShell.Commands.LocalPrincipal[]]$Member)
    if($Group -ne 'FixtureOwned' -or $Member.Count -ne 1){throw 'Wrong removal binding'}
    $script:calls++
    if(-not $script:retain){$script:members=@($script:members|Where-Object {$_.SID.Value -ne $Member[0].SID.Value})}
}
$cases=0
$rejected=$false
try{Remove-LocalGroupMember -Group 'FixtureOwned' -Member $wanted.SID}catch [Management.Automation.ParameterBindingException]{$rejected=$true}
if(-not $rejected -or $script:calls){throw 'Native LocalPrincipal binding must reject the original SecurityIdentifier argument.'};$cases++
if(-not(Remove-VerifiedMember 'FixtureOwned' $wanted.SID.Value)){throw 'Exact native member removal did not succeed.'};$cases++
if($script:members.Count -ne 1 -or $script:members[0].SID.Value -ne $other.SID.Value){throw 'Unrelated native principal changed.'};$cases++
if(Remove-VerifiedMember 'FixtureOwned' $wanted.SID.Value){throw 'Absent member must be an idempotent no-op.'};$cases++
$script:members=@($wanted,$wanted,$other);$beforeCalls=$script:calls;$rejected=$false
try{$null=Remove-VerifiedMember 'FixtureOwned' $wanted.SID.Value}catch{$rejected=$true}
if(-not $rejected -or $script:calls -ne $beforeCalls){throw 'Duplicate identity must reject without mutation.'};$cases++
$script:members=@($wanted,$other);$script:retain=$true;$rejected=$false
try{$null=Remove-VerifiedMember 'FixtureOwned' $wanted.SID.Value}catch{$rejected=$true}
if(-not $rejected){throw 'Unproven removal must not report success.'};$cases++
$script:retain=$false;$beforeCalls=$script:calls;$rejected=$false
try{$null=Remove-VerifiedMember 'FixtureOwned' 'not-a-sid'}catch{$rejected=$true}
if(-not $rejected -or $script:calls -ne $beforeCalls){throw 'Invalid SID must reject without mutation.'};$cases++
$wanted.Name='FIXTURE\UnresolvableRenamedLabel'
if(-not(Remove-VerifiedMember 'FixtureOwned' $wanted.SID.Value)){throw 'Removal must retain native SID identity regardless of account label.'};$cases++
@{verdict='PASS';cases=$cases;nativeLocalPrincipalBinding=$true;productionFunctionExecuted=$true;windowsGroupsMutated=$false}|ConvertTo-Json -Compress
