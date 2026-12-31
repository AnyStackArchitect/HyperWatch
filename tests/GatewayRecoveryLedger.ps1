# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$Temporary)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
# Resolve the command through the recovery wrapper's actual direct imports in
# a fresh local scope. Nested modules' private imports do not export authority
# into the caller. No lifecycle function or native mutation is invoked here.
$restoreText=[IO.File]::ReadAllText((Join-Path $root 'scripts/Restore-HyperWatchBackup.ps1'))
$preamble=$restoreText.Substring(0,$restoreText.IndexOf('$HyperWatchLifecycleLease='))
$directImports=@([regex]::Matches($preamble,"Import-Module \(Join-Path \`$PSScriptRoot '([^']+\.psm1)'\)"))
& {
 foreach($match in $directImports){Import-Module (Join-Path (Join-Path $root 'scripts') $match.Groups[1].Value) -Scope Local -ErrorAction Stop}
 $command=Get-Command Get-HyperWatchAccessGroupRecoveryPath -ErrorAction Stop
 if($command.ModuleName -cne 'HyperWatch.ProtectedState'){throw 'Restore recovery resolver is not supplied by its trusted production module'}
}
$errors=$null;$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/HyperWatch.ProtectedState.psm1'),[ref]$tokens,[ref]$errors)
$function=@($ast.FindAll({param($node)$node-is[Management.Automation.Language.FunctionDefinitionAst]-and$node.Name-ceq'Get-HyperWatchAccessGroupRecoveryPath'},$true))
if($function.Count-ne1){throw 'Missing production recovery ledger resolver'}
. ([scriptblock]::Create($function[0].Extent.Text))
# Policy test only: the actual native ACL/link validator has separate native
# coverage. This mock verifies that the selected path reaches that boundary.
$script:seen=@();$script:deny=$false
function Assert-HyperWatchStateObject([string]$Path){$script:seen+=@($Path);if($script:deny){throw 'EXPECTED_ACL_REFUSAL'}}
Import-Module (Join-Path $root 'scripts/HyperWatch.Config.psm1') -Force
$custom=Join-Path $Temporary 'custom';New-Item -ItemType Directory $custom|Out-Null
$ledger=Join-Path $custom 'access-groups.json';'{}'|Set-Content $ledger -Encoding utf8
$config=Join-Path $Temporary 'literal.ps1';"`$env:HYPERWATCH_GROUP_SOURCE = 'bridge-role'"|Set-Content $config -Encoding utf8
$env:HYPERWATCH_ACCESS_GROUP_STATE_PATH='C:\untrusted-ambient\wrong.json'
Import-HyperWatchLiteralEnvConfig -Path $config|Out-Null
if($env:HYPERWATCH_ACCESS_GROUP_STATE_PATH){throw 'Inherited recovery path escaped authoritative config clearing'}
$selected=Get-HyperWatchAccessGroupRecoveryPath -SetupStateRoot $custom -GroupSource $env:HYPERWATCH_GROUP_SOURCE
if($selected-cne$ledger-or$script:seen.Count-ne1-or$script:seen[0]-cne$ledger){throw 'Selected private ledger did not reach trust boundary'}
$script:deny=$true;$refused=$false
try{$null=Get-HyperWatchAccessGroupRecoveryPath -SetupStateRoot $custom -GroupSource 'bridge-role'}catch{if($_.Exception.Message-ceq'EXPECTED_ACL_REFUSAL'){$refused=$true}else{throw}}
if(-not$refused){throw 'Untrusted selected ledger was accepted'}
$script:deny=$false;$missing=Join-Path $Temporary 'missing'
foreach($source in @('bridge-role',' BRIDGE-ROLE ')){
 $refused=$false
 try{$null=Get-HyperWatchAccessGroupRecoveryPath -SetupStateRoot $missing -GroupSource $source}catch{$refused=$true}
 if(-not$refused){throw 'Missing mandatory selected ledger was accepted'}
}
if($null-ne(Get-HyperWatchAccessGroupRecoveryPath -SetupStateRoot $missing -GroupSource 'ad')){throw 'AD-only backup fabricated a role ledger'}
$backup=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Backup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if(@($backup.ParamBlock.Parameters|Where-Object {$_.Name.VariablePath.UserPath-ceq'SetupStateRoot'}).Count-ne1){throw 'Backup omits explicit Setup state root parameter'}
foreach($name in @('Backup-HyperWatch.ps1','Restore-HyperWatchBackup.ps1')){
 $text=[IO.File]::ReadAllText((Join-Path $root ('scripts/'+$name)))
 if($text-notmatch'Get-HyperWatchAccessGroupRecoveryPath\s+-SetupStateRoot\s+\$SetupStateRoot'){throw 'Recovery wrapper does not bind its selected Setup root'}
}
@{verdict='PASS_RECOVERY_LEDGER_POLICY_ONLY';nativeStateMutationsPerformed=$false;realAclValidationPerformed=$false}|ConvertTo-Json -Compress
