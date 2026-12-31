# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\HyperWatch.TrustedHosts.psm1'),[ref]$tokens,[ref]$errors)
foreach($definition in $ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){Invoke-Expression $definition.Extent.Text}
$env:NODE_ENV='test';$env:HYPERWATCH_HOST_HELPER_STATE_DIR=Join-Path ([IO.Path]::GetTempPath()) 'hw-virtual-ledger'
$script:Ledger=$null;$script:Entries='';$script:Writes=0;$script:FailIntent=$false
function Initialize-HyperWatchStateDirectory {param($Path)}
function Assert-HyperWatchStateObject {param($Path)}
function Test-Path {param($LiteralPath,$PathType) return $null -ne $script:Ledger}
function Get-Content {param($LiteralPath,[switch]$Raw,$Encoding,$ErrorAction) return $script:Ledger}
function Get-Item {param($LiteralPath,$ErrorAction) return [pscustomobject]@{Value=$script:Entries}}
function Set-Item {
    param($LiteralPath,$Value,[switch]$Force,$ErrorAction)
    $current=$script:Ledger|ConvertFrom-Json
    if(-not $current.PSObject.Properties['pending']){throw 'WSMan mutation occurred before durable intent.'}
    $script:Entries=$Value;$script:Writes++
}
function Write-HyperWatchStateJson {
    param($Path,$Value)
    if($script:FailIntent){throw 'Injected intent write failure'}
    $script:Ledger=$Value|ConvertTo-Json -Depth 6 -Compress
}
function Assert-Value($Actual,$Expected,[string]$Label){if($Actual -ne $Expected){throw "$Label expected=$Expected actual=$Actual"}}

$script:Ledger='{"version":1,"owned":[]}';$script:Entries='external.invalid'
$added=Add-HyperWatchTrustedHost 'owned.invalid'
Assert-Value $added.owned $true 'Add ownership'
Assert-Value $script:Entries 'external.invalid,owned.invalid' 'Add preserves external host'
$removed=Remove-HyperWatchTrustedHost 'owned.invalid'
Assert-Value $removed.owned $false 'Remove ownership'
Assert-Value $script:Entries 'external.invalid' 'Remove preserves external host'
# Simulate termination after Windows mutation but before ledger completion.
$script:Ledger='{"version":1,"owned":[],"pending":{"host":"owned.invalid","beforePresent":false}}'
$script:Entries='external.invalid,owned.invalid,new-external.invalid'
$recovered=Read-HyperWatchTrustedHostsLedger
Assert-Value $script:Entries 'external.invalid,new-external.invalid' 'Interrupted add recovery'
Assert-Value @($recovered.owned).Count 0 'Interrupted add ownership'
$script:Ledger='{"version":1,"owned":["owned.invalid"],"pending":{"host":"owned.invalid","beforePresent":true}}'
$script:Entries='external.invalid,new-external.invalid'
$recovered=Read-HyperWatchTrustedHostsLedger
Assert-Value $script:Entries 'external.invalid,new-external.invalid,owned.invalid' 'Interrupted remove recovery'
Assert-Value @($recovered.owned).Count 1 'Interrupted remove ownership'
$script:FailIntent=$true;$beforeWrites=$script:Writes
try{$null=Add-HyperWatchTrustedHost 'never-added.invalid';throw 'Intent fault unexpectedly accepted'}catch{if($_.Exception.Message -notmatch 'Injected intent write failure'){throw}}
Assert-Value $script:Writes $beforeWrites 'Intent failure must precede WSMan mutation'
$script:FailIntent=$false
function Remove-Item {param($LiteralPath,[switch]$Force,$ErrorAction) $script:Ledger=$null}
Remove-HyperWatchOwnedTrustedHosts
Assert-Value $script:Entries 'external.invalid,new-external.invalid' 'Uninstall preserves unowned entries'
if($null -ne $script:Ledger){throw 'Uninstall left an owned TrustedHosts ledger.'}
Write-Host 'TrustedHosts durable recovery fixtures passed.'
