# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$Builder,[Parameter(Mandatory)][string]$GatewayBundleDirectory,
    [Parameter(Mandatory)][string]$Stage,[Parameter(Mandatory)][string]$Node,
    [Parameter(Mandatory)][string]$Commit,[Parameter(Mandatory)][string]$Tree)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($Builder,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Package builder parse failed'}
$blocks=@($ast.FindAll({param($item) $item -is [Management.Automation.Language.IfStatementAst] -and $item.Clauses.Count -eq 1 -and $item.Clauses[0].Item1.Extent.Text -ceq '$GatewayBundleDirectory'},$true))
# Other gateway-selected blocks validate WSL prerequisites; select the actual
# verified byte-copy block by its direct source and destination assignments.
$blocks=@($blocks | Where-Object {
    $assigned=@($_.Clauses[0].Item2.Statements | Where-Object {$_ -is [Management.Automation.Language.AssignmentStatementAst]} | ForEach-Object {$_.Left.Extent.Text})
    @($assigned | Where-Object {$_ -ceq '$bundleSource'}).Count -eq 1 -and
        @($assigned | Where-Object {$_ -ceq '$bundleStage'}).Count -eq 1
})
if($blocks.Count -ne 1){throw 'Expected the actual optional gateway packaging block exactly once'}
$stage=[IO.Path]::GetFullPath($Stage);$NodeDestination=$Node;$SourceCommit=$Commit;$ownerSourceTree=$Tree
& ([scriptblock]::Create($blocks[0].Extent.Text))
'PACKAGE_BUNDLE_COPY_OK_BYTES_ONLY'
