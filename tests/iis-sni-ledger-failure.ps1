# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup parse failed.'}
$rootTry=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.TryStatementAst] -and $n.CatchClauses.Count -eq 1 -and $n.CatchClauses[0].Body.Extent.Text.Contains('$script:CleanInstallRollbackEligible')},$true))[0]
$body=$rootTry.CatchClauses[0].Body.Extent.Text
$handler=[scriptblock]::Create($body.Substring(1,$body.Length-2))
foreach($name in @('Save-HyperWatchCreatedSniReservation','Assert-HyperWatchRollbackLedgerComplete')){
    $definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true)
    if(-not $definition){throw 'SNI ledger boundary function missing.'}
    . ([scriptblock]::Create($definition.Extent.Text))
}
$Action='Install';$script:CleanInstallRollbackEligible=$true
# The extracted catch runs with the same non-maintenance Install context as Setup.
$managedMaintenance=$false
$managedInterruptedRepair=$false
$failedRestoreServices=$null
$script:WslPrerequisiteHelperActive=$false
$script:CreatedSniReservationPendingLedger=$true
$script:RollbackState='not-required';$script:CurrentSetupStage='iis-https'
$script:AccessGroupsCreatedThisRun=$false;$script:rollbackCalls=0;$script:stateExists=$true
$StatePath='fixture-state';$SourcePath='C:\Fixture';$InstallPath='C:\Fixture\App';$DataPath='C:\Fixture\Data';$SetupStateRoot='C:\Fixture\Setup'
function Test-Path {[CmdletBinding()]param([string]$Path,[string]$LiteralPath,[string]$PathType) return $script:stateExists}
function Write-SetupProgress($Stage,$State,$Message) {}
$HyperWatchLifecycleLease=$null
function Invoke-HyperWatchLifecycleChild {param($Lease,[string[]]$Arguments) $script:rollbackCalls++;$script:stateExists=$false;$global:LASTEXITCODE=0 }
$failureText=''
try{throw 'Injected ownership ledger write failure after successful SNI creation.'}catch{try{. $handler}catch{$failureText=$_.Exception.Message}}
if($script:rollbackCalls -or -not $script:stateExists -or $script:RollbackState -ne 'unproven' -or $failureText -notmatch 'could not be proven' -or $failureText -notmatch 'HTTPS SNI reservation was created but its ownership could not be persisted'){
    throw ('Unpersisted SNI ownership allowed destructive rollback or false completion. Calls='+$script:rollbackCalls+' State='+$script:RollbackState+' Failure='+$failureText)
}
$cases=1
function Set-StateProperty($Object,$Name,$Value){$Object[$Name]=$Value}
function Save-State($State){if($script:failSave){throw 'Injected durable ledger write failure.'}}
$script:failSave=$true;$script:CreatedSniReservationPendingLedger=$false;$state=@{iis=@{sniReservationCreated=$false}};$rejected=$false
try{Save-HyperWatchCreatedSniReservation $state}catch{$rejected=$true}
if(-not $rejected -or -not $script:CreatedSniReservationPendingLedger){throw 'Failed ownership write lost its pending mutation flag.'};$cases++
$rejected=$false
try{Assert-HyperWatchRollbackLedgerComplete}catch{$rejected=$true}
if(-not $rejected){throw 'Unpersisted ownership was authorized for rollback.'};$cases++
$script:failSave=$false
Save-HyperWatchCreatedSniReservation $state
Assert-HyperWatchRollbackLedgerComplete
if($script:CreatedSniReservationPendingLedger -or -not $state.iis.sniReservationCreated){throw 'Successful durable ownership was not committed.'};$cases++
@{verdict='PASS';cases=$cases;productionCatchAndFunctionsExecuted=$true;systemResourcesMutated=$false}|ConvertTo-Json -Compress
