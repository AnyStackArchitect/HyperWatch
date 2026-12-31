# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([string]$CaptureSource=(Join-Path $PSScriptRoot 'Capture-HyperWatchSetupVisual.ps1'))
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($CaptureSource,[ref]$tokens,[ref]$errors)
$assignment=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$scales'},$true)
if($errors.Count -or -not $assignment){throw 'Visual capture scale assignment cannot be loaded'}
foreach($NativeDpi in @(0,96,120,144)){
    . ([scriptblock]::Create($assignment.Extent.Text))
    $expected=if($NativeDpi){54}else{162}
    if(54*$scales.Count -ne $expected){throw 'Native capture lost its complete page inventory'}
    if($NativeDpi -and ($scales.Count -ne 1 -or [int]$scales[0] -ne $NativeDpi*100/96)){throw 'Requested native scale changed'}
    if(-not $NativeDpi -and ($scales -join ',') -ne '100,125,150'){throw 'Default capture lost existing coverage'}
}
@{verdict='PASS';cases=4;nativeStrictMode=$true;desktopChanged=$false}|ConvertTo-Json -Compress
