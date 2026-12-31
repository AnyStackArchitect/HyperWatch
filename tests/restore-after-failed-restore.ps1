# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped parts of Restore that follow an earlier failed restore, with
# services that exist only in this process.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Restore-HyperWatchBackup.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production restore did not parse.'}
$ifs=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst]},$true))
$removal=@($ifs|Where-Object {$_.Clauses[0].Item1.Extent.Text -clike '*Remove-HyperWatchStagedGatewayPackage*'})
$revival=@($ifs|Where-Object {$_.Clauses[0].Item1.Extent.Text -ceq '$replacesFailedRestore'})
if($removal.Count -ne 1 -or $revival.Count -ne 1){throw 'The parts of the production restore were not found.'}
$remove=[scriptblock]::Create($removal[0].Extent.Text);$revive=[scriptblock]::Create($revival[0].Extent.Text)

$definitions=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper'|ForEach-Object {[pscustomobject]@{Name=$_}})
$serviceRuntime=$true;$InstallPath='C:\Synthetic';$DataPath='C:\Synthetic\data';$SetupStateRoot='C:\Synthetic\setup';$HyperWatchLifecycleLease='lease'
function Remove-HyperWatchStagedGatewayPackage {param($Lease,$InstallPath)$script:events+=,'staged';$script:staged}
function Test-HyperWatchGatewayResidue {$script:residue}
function Resolve-HyperWatchDisabledServices {param($InstallPath,$DataPath,$Action,[switch]$Start)$script:events+=,"resolve $Action$Start".Replace('False','');if($script:disabled){throw 'Run Repair first'}}
function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)[pscustomobject]@{Running=($Definition.Name -ne 'HyperWatchHostHelper' -or $script:helper)}}
function Start-HyperWatchFailedHostHelper {param($InstallPath)$script:events+=,'start helper';if($script:helperFailed){$script:helper=$true};$script:helperFailed}
function Invoke-HyperWatchGatewayRemoval {param($Lease,$InstallPath,$SetupStateRoot)$script:events+=,'remove';[pscustomobject]@{gatewayRemoved=$true;coreBefore='core'}}
function Invoke-Removal([bool]$Staged,[bool]$Residue,[bool]$Disabled,[bool]$Helper){
    $gatewayMissing=$Staged;$script:staged=$Staged;$script:residue=$Residue;$script:disabled=$Disabled;$script:helper=$Helper;$script:events=@();$script:maintenance=$null
    try{. $remove;$script:maintenance=$gatewayMaintenance;return ''}catch{return $_.Exception.Message}
}
function Check($Condition,[string]$Message){if(-not $Condition){throw ($Message+' events='+($script:events -join ','))};$script:cases++}
$cases=0;$helperFailed=$false
$failure=Invoke-Removal $true $true $true $false
Check ($failure -ceq '' -and ($events -join ',') -ceq 'staged' -and $maintenance.gatewayRemoved -and -not $maintenance.coreBefore.Running) "A copied package must go without the services, and count as a removed gateway: $failure"
$failure=Invoke-Removal $false $true $true $false
Check ($failure -ceq 'Run Repair first' -and ($events -join ',') -ceq 'staged,resolve Restore' -and $null -eq $maintenance) "A built gateway was removed without its services: $failure"
$failure=Invoke-Removal $false $true $false $false
Check ($failure -like 'HyperWatch Host Helper is not running*Nothing was changed*' -and 'remove' -cnotin $events) "A stopped Host Helper was not named: $failure"
$failure=Invoke-Removal $false $true $false $true
Check ($failure -ceq '' -and $maintenance.gatewayRemoved -and ($events -join ',') -ceq 'staged,resolve Restore,start helper,remove') "The normal removal changed: $failure"
$helperFailed=$true;$failure=Invoke-Removal $false $true $false $false;$helperFailed=$false
Check ($failure -ceq '' -and $maintenance.gatewayRemoved -and ($events -join ',') -ceq 'staged,resolve Restore,start helper,remove') "A Host Helper that had crashed was not started: $failure"
$failure=Invoke-Removal $false $false $true $false
Check ($failure -ceq '' -and ($events -join ',') -ceq 'staged,remove') "Without a gateway the services are not needed: $failure"

$events=@()
foreach($replacesFailedRestore in $true,$false){
    $originalRuntimeState=@($definitions|ForEach-Object {[pscustomobject]@{Name=$_.Name;StartMode='Disabled';Running=$false}})
    $runtimeWasRunning=$false;$collectorWasRunning=$false;$helperWasRunning=$false
    . $revive
    $started=@($originalRuntimeState|Where-Object {$_.StartMode -ceq 'Auto' -and $_.Running}).Count
    Check ($started -eq $(if($replacesFailedRestore){3}else{0}) -and @($runtimeWasRunning,$collectorWasRunning,$helperWasRunning|Where-Object {$_ -eq $replacesFailedRestore}).Count -eq 3) 'Only a restore that replaces a failed one may start disabled services.'
}
# They may start only once the backup and the settings of this server are in place.
$body=$revival[0].Parent;$following=$body.Statements[$body.Statements.IndexOf($revival[0])+1]
Check ($following.Extent.Text -ceq '$resumeRuntime=$true') 'The services would start before the restore is complete.'
[ordered]@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
