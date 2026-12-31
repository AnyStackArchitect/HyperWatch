# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Install-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Installer parse failed'}
$loops=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.ForEachStatementAst] -and $n.Variable.VariablePath.UserPath -ceq 'file' -and $n.Condition.Extent.Text.Contains("'package.json'")},$true))
if($loops.Count -ne 3 -or @($loops | Where-Object {-not $_.Condition.Extent.Text.Contains("'PACKAGE-MANIFEST.json'")}).Count){throw 'Manifest must participate in all actual package copy/snapshot/rollback loops'}
$work=Join-Path ([IO.Path]::GetTempPath()) ('hw-install-manifest-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
$SourcePath=Join-Path $work 'source';$InstallPath=Join-Path $work 'installed';$repairRollback=Join-Path $work 'rollback'
$null=New-Item -ItemType Directory -Path $SourcePath,$InstallPath,$repairRollback
$checks=0
try{
    $copy=@($loops | Where-Object {$_.Body.Extent.Text.Contains('Join-Path $SourcePath $file')})
    $snapshot=@($loops | Where-Object {$_.Body.Extent.Text.Contains('Copy-Item $source (Join-Path $repairRollback $file)')})
    $rollback=@($loops | Where-Object {$_.Body.Extent.Text.Contains('$old=Join-Path $repairRollback $file')})
    if($copy.Count -ne 1 -or $snapshot.Count -ne 1 -or $rollback.Count -ne 1){throw 'Actual package loop selectors are ambiguous'}
    $newBytes=[byte[]](1,2,3,128,255);$oldBytes=[byte[]](239,187,191,10,13,5)
    [IO.File]::WriteAllBytes((Join-Path $SourcePath 'PACKAGE-MANIFEST.json'),$newBytes)
    . ([scriptblock]::Create($copy[0].Extent.Text))
    if([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $InstallPath 'PACKAGE-MANIFEST.json'))) -cne [Convert]::ToBase64String($newBytes)){throw 'Fresh Install lost exact manifest bytes'};$checks++
    [IO.File]::WriteAllBytes((Join-Path $InstallPath 'PACKAGE-MANIFEST.json'),$oldBytes)
    . ([scriptblock]::Create($snapshot[0].Extent.Text))
    . ([scriptblock]::Create($copy[0].Extent.Text))
    . ([scriptblock]::Create($rollback[0].Extent.Text))
    if([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $InstallPath 'PACKAGE-MANIFEST.json'))) -cne [Convert]::ToBase64String($oldBytes)){throw 'Failed Repair did not restore exact original manifest bytes'};$checks++
    Remove-Item -LiteralPath (Join-Path $repairRollback 'PACKAGE-MANIFEST.json') -Force
    . ([scriptblock]::Create($copy[0].Extent.Text))
    . ([scriptblock]::Create($rollback[0].Extent.Text))
    if(Test-Path -LiteralPath (Join-Path $InstallPath 'PACKAGE-MANIFEST.json')){throw 'Failed Repair did not restore original manifest absence'};$checks++
    [ordered]@{verdict='PASS_ACTUAL_MANIFEST_COPY_AND_ROLLBACK';checks=$checks;installerInvoked=$false;platformChanged=$false}|ConvertTo-Json -Compress
}finally{
    $resolved=[IO.Path]::GetFullPath($work)
    if(-not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::OrdinalIgnoreCase) -or (Split-Path $resolved -Leaf) -notmatch '^hw-install-manifest-[0-9a-f]{32}$'){throw 'Unsafe owned fixture cleanup'}
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
