# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$file=Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts\Invoke-LocalValidation.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$null,[ref]$null)
$body=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.TryStatementAst] -and $n.Body.Extent.Text.Contains('$plan=@(')},$true))
if($body.Count -ne 1){throw 'Validation plan identity differs'}
$statements=@($body[0].Body.Statements);$first=-1;$last=-1
for($i=0;$i -lt $statements.Count;$i++){
 if($statements[$i] -is [Management.Automation.Language.AssignmentStatementAst] -and $statements[$i].Operator -eq [Management.Automation.Language.TokenKind]::Equals -and $statements[$i].Left.Extent.Text -ceq '$plan'){if($first -ne -1){throw 'Multiple plan initializers'};$first=$i}
 if($statements[$i] -is [Management.Automation.Language.AssignmentStatementAst] -and $statements[$i].Left.Extent.Text -ceq '$report'){$last=$i;break}
}
if($first -lt 0 -or $last -le $first){throw 'Actual plan range not found'}
$block=[scriptblock]::Create(($statements[$first..($last-1)]|ForEach-Object {$_.Extent.Text}) -join "`r`n")
$Node22Path='node22';$Node24Path='node24';$PythonPath='python';$PythonVersion='3.13.12';$powershell='powershell';$TestConcurrency=1;$NodeTimeoutSeconds=1800;$PythonTimeoutSeconds=900
. $block
$names=@($plan|ForEach-Object name)
$expected=@('tool-node22','tool-node24','tool-python','node22-tests','node22-smoke','node24-tests','node24-smoke','gateway-python','powershell','disclosure-review')
foreach($required in $expected){if(@($names|Where-Object {$_ -ceq $required}).Count -ne 1){throw 'Required phase lost or repeated'}}
if($names.Count -ne $expected.Count){throw 'Unreviewed validation phase'}
foreach($runtime in @('node22','node24')){if(@($plan|Where-Object name -ceq ($runtime+'-tests'))[0].args -cnotcontains 'tests/*.test.mjs'){throw 'Node assertions are not mandatory'}}
$root=Split-Path -Parent $PSScriptRoot
foreach($relative in @($plan|ForEach-Object {$_.args}|Where-Object {$_ -match '\A(tests|scripts)/[^*]+\z'})){if(-not(Test-Path -LiteralPath (Join-Path $root $relative) -PathType Leaf)){throw ('Phase names a file that is not in the source: '+$relative)}}
$source=[IO.File]::ReadAllText($file)
if($source -match '\$Profile\b'){throw 'Every phase is mandatory; there is no reduced profile'}
'PASS: the generated validation plan contains every mandatory phase; no native operation.'
