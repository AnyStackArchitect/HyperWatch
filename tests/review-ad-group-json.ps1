# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$ResolverPath = (Join-Path $PSScriptRoot '..\scripts\Get-HyperWatchUserGroups.ps1')
)
$ErrorActionPreference = 'Stop'

# Unit coverage of the exact production serialization statement, not a copied
# formula or a claim of live AD acceptance. The separate win2025 gate executes
# the complete resolver against its authenticated domain user.
$resolvedPath = (Resolve-Path -LiteralPath $ResolverPath -ErrorAction Stop).Path
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($resolvedPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Resolver source must parse before serialization can be tested.' }
$pipelines = @($ast.FindAll({
    param($node)
    if ($node -isnot [System.Management.Automation.Language.PipelineAst]) { return $false }
    foreach ($element in $node.PipelineElements) {
        if ($element -is [System.Management.Automation.Language.CommandAst] -and $element.GetCommandName() -eq 'ConvertTo-Json') { return $true }
    }
    return $false
}, $true))
if ($pipelines.Count -ne 1) { throw 'Expected exactly one production JSON serialization pipeline.' }
$serialize = [scriptblock]::Create($pipelines[0].Extent.Text)
$counts = @(0,1,4,128)
foreach ($count in $counts) {
    # Match production's actual collection type AND construction method.
    $groups = New-Object System.Collections.Generic.List[object]
    $user = [pscustomobject]@{SamAccountName=('fixture-' + [char]0x00e9)}
    for ($i = 0; $i -lt $count; $i++) {
        $groups.Add([pscustomobject]@{
            name=('Role "' + $i + '" ' + [char]0x03a9)
            samAccountName=('Role-' + $i)
            qualifiedName=('FIXTURE\Role-' + $i)
            sid=('S-1-5-21-1-2-3-' + (1000 + $i))
        })
    }
    $json = & $serialize
    if ($json -isnot [string]) { throw "Count ${count}: resolver must emit exactly one JSON string." }
    $decoded = $json | ConvertFrom-Json
    if ($decoded.identity -cne $user.SamAccountName) { throw "Count ${count}: identity changed during serialization." }
    if ($decoded.groups -isnot [array]) { throw "Count ${count}: groups must remain a JSON array, including zero and one group." }
    if ($decoded.groups.Count -ne $count) { throw "Count ${count}: group count changed during serialization." }
    for ($i = 0; $i -lt $count; $i++) {
        foreach ($field in @('name','samAccountName','qualifiedName','sid')) {
            if ($decoded.groups[$i].$field -cne $groups[$i].$field) { throw "Count ${count}: group ${i} field $field did not round-trip." }
        }
    }
    Write-Output "PASS AD group JSON count=$count"
}
Write-Output ('PASS production serialization: ' + ($counts -join ',') + '; identity, arrays, SID/name parity, quotes and Unicode')
