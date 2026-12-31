# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$errors=$null;$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts/HyperWatch.ProtectedState.psm1'),[ref]$tokens,[ref]$errors)
$function=@($ast.FindAll({param($node)$node-is[Management.Automation.Language.FunctionDefinitionAst]-and$node.Name-ceq'Test-HyperWatchStateSecurityEqual'},$true))
if($function.Count-ne1){throw 'Missing production idempotent state-security comparison'}
. ([scriptblock]::Create($function[0].Extent.Text))
function Security([string]$Sddl){$a=[Security.AccessControl.DirectorySecurity]::new();$a.SetSecurityDescriptorSddlForm($Sddl);return $a}
$desired=Security 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
foreach($sddl in @('O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)','O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')){
 if(-not(Test-HyperWatchStateSecurityEqual (Security $sddl) $desired)){throw 'Identical effective state security was treated as a write'}
}
foreach($sddl in @(
 'O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)',
 'O:BAG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)',
 'O:BAG:SYD:P(A;OICI;FR;;;SY)(A;OICI;FA;;;BA)',
 'O:BAG:SYD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)',
 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FR;;;BU)',
 'O:BAG:SYD:P(D;;FW;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
)){
 if(Test-HyperWatchStateSecurityEqual (Security $sddl) $desired){throw 'A real owner, permission, protection or inheritance-rule change was skipped'}
}
@{verdict='PASS_ACL_COMPARISON_POLICY_ONLY';filesystemAclModified=$false}|ConvertTo-Json -Compress
