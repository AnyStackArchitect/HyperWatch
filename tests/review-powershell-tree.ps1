# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$files=@(Get-ChildItem (Join-Path $root 'collector'),(Join-Path $root 'scripts'),(Join-Path $root 'tests') -Recurse -File | Where-Object { $_.Extension -in @('.ps1','.psm1') })
foreach ($file in $files) {
    $tokens=$null;$errors=$null
    [void][Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
    if($errors.Count){throw ('PowerShell syntax: '+$file.Name+' '+(($errors|ForEach-Object{$_.Message}) -join '; '))}
}
@{verdict='PASS';files=$files.Count} | ConvertTo-Json -Compress
exit 0
