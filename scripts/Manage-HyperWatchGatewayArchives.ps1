# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateSet('Inventory','CompressCompleted')][string]$Action='Inventory',
    [string]$ArchiveId
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Assert-HyperWatchInstalledExecutionTrust (Split-Path -Parent $PSScriptRoot)
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayArchives.psm1') -ErrorAction Stop
if($Action -ceq 'Inventory'){
    if($ArchiveId){throw 'ArchiveId is used with CompressCompleted.'}
    Get-HyperWatchGatewayArchiveInventory | ConvertTo-Json -Depth 5
    return
}
if(-not $ArchiveId){throw 'Select one completed archive ID from the inventory.'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$lease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action 'CompressCompletedGatewayArchive'
try{Compress-HyperWatchCompletedGatewayArchive -ArchiveId $ArchiveId -Lease $lease | ConvertTo-Json -Depth 5}
finally{$lease.Dispose()}
