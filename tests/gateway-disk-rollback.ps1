# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs Setup's gateway step and its failure handler for a clean Install whose
# second disk check refuses. Everything that would change this computer is a stand-in.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup does not parse.'}
$main=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.TryStatementAst] -and $n.CatchClauses.Count -eq 1 -and $n.CatchClauses[0].Body.Extent.Text.Contains('Assert-HyperWatchRollbackLedgerComplete')},$true))[0]
$step=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if($preservedGateway){') -and $n.Extent.Text.Contains("Write-SetupProgress 'gateway-install' 'running'")},$true))
if(-not $main -or $step.Count -ne 1){throw 'The gateway step or the failure handler of Setup moved.'}
$handler=[scriptblock]::Create($main.CatchClauses[0].Body.Extent.Text.Trim('{','}'))
$step=[scriptblock]::Create($step[0].Extent.Text)

$Action='Install';$GatewayMode='LocalManagedWsl';$GatewaySelection=New-Object object;$state=[pscustomobject]@{}
$managedMaintenance=$false;$managedInterruptedRepair=$false;$managedFreshProvisioning=$false;$failedRestoreServices=$null;$preservedGateway=$null
$StatePath='ledger';$SourcePath='C:\Fixture';$InstallPath='C:\Fixture\App';$DataPath='C:\Fixture\Data';$SetupStateRoot='C:\Fixture\Setup'
$RunId='0'*32;$LogPath='C:\Fixture\setup.log';$HyperWatchLifecycleLease=$null;$freshTransaction=@{}
$script:CleanInstallRollbackEligible=$true;$script:WslPrerequisiteHelperActive=$false;$script:AccessGroupsCreatedThisRun=$false
$script:RollbackState='not-required';$script:RollbackEvidenceToArchive='';$script:CurrentSetupStage='gateway-install'
$script:ledger=$true;$script:log=[Collections.Generic.List[string]]::new()
function Event([string]$Text){$script:log.Add($Text)}
function Test-Path {[CmdletBinding()]param([string]$Path,[string]$LiteralPath,[string]$PathType)$script:ledger}
function Remove-Item {[CmdletBinding()]param($LiteralPath,[switch]$Force)Event 'remove ledger';$script:ledger=$false}
function Write-SetupProgress($Stage,$State,$Message){Event "$Stage $State"}
function Get-HyperWatchGatewaySelectionView {[pscustomobject]@{sourceCommit='a';sourceTree='b';bundleManifestSha256='c'}}
function Assert-HyperWatchGatewayDiskReserve {throw 'GW_SELECTION_DISK_RESERVE: no room'}
function Assert-HyperWatchRollbackLedgerComplete {}
function Initialize-HyperWatchStateDirectory($Path){}
function Invoke-HyperWatchLifecycleChild {param($Lease,[hashtable]$FreshTransaction,[string[]]$Arguments)Event ((@($Arguments|Where-Object {$_ -match 'Uninstall|^-Remove'})|Split-Path -Leaf) -join ' ');$global:LASTEXITCODE=0}
foreach($name in 'Stop-Service','Get-Service','Start-Service','Set-StateProperty','Save-State','Publish-HyperWatchGatewaySelection'){
    Set-Item "function:$name" ([scriptblock]::Create("Event 'unexpected $name';throw 'The gateway step went on.'"))
}
$failure='';try{. $step}catch{try{. $handler}catch{$failure=$_.Exception.Message}}
[ordered]@{failure=$failure;log=@($script:log);evidence=$script:RollbackEvidenceToArchive}|ConvertTo-Json -Compress
