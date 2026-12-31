# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

function Get-HyperWatchGatewayResidueLocations {
    $programData=[Environment]::GetFolderPath('CommonApplicationData')
    $helper=Join-Path $programData 'HyperWatch-HostHelper'
    foreach($name in @('gateway','gateway-bundles','gateway-inbox','gateway-staging','gateway-import',
        'gateway-import-history','gateway-import-origin','gateway-import-transition','gateway-import-publication',
        'gateway-import-committed','gateway-import-retirement','gateway-key-envelope','gateway-runtime-key',
        'gateway-publication-recovery','gateway-vhd-mount','gateway-removal','gateway-initialized-rollback')){
        Join-Path $helper $name
    }
    Join-Path $programData 'HyperWatch-GatewayData'
}
function Get-HyperWatchGatewayResidueItem([string]$Path) {
    try{$item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop}
    catch [System.Management.Automation.ItemNotFoundException]{return $null}
    # The Host Helper keeps this folder after it removed a gateway whose
    # installation never finished. Only what is still in it is state.
    if((Split-Path -Leaf $Path) -ceq 'gateway-initialized-rollback' -and $item.PSIsContainer -and
        -not @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count){return $null}
    return $item
}
function Assert-HyperWatchNoGatewayResidue {
    # Fixed read-only admission, never a stopped/removed/reconciled receipt.
    # Even an empty preparation directory is retained state. Ordinary setup
    # has no authority to erase it or infer native quiescence from absence.
    foreach($path in @(Get-HyperWatchGatewayResidueLocations)){
        try{
            Assert-HyperWatchStatePath $path
            $item=Get-HyperWatchGatewayResidueItem $path
        }catch{
            throw [InvalidOperationException]::new('GW_SETUP_GATEWAY_STATE_UNVERIFIABLE: Gateway recovery state could not be safely inspected; ordinary setup is blocked.',$_.Exception)
        }
        if($null -ne $item){
            throw 'GW_SETUP_GATEWAY_RECONCILIATION_REQUIRED: Preserve the managed gateway journals, bundle preparation and owned storage; complete its separately qualified lifecycle before ordinary setup or restore.'
        }
    }
}
function Test-HyperWatchGatewayResidue {
    $present=$false
    foreach($path in @(Get-HyperWatchGatewayResidueLocations)){
        Assert-HyperWatchStatePath $path
        if($null -ne (Get-HyperWatchGatewayResidueItem $path)){$present=$true}
    }
    return $present
}
function Get-HyperWatchStagedGatewayInbox {
    # Setup copies the gateway package here before Core installs the gateway.
    # With nothing else present, that installation has never begun.
    $present=@(foreach($path in @(Get-HyperWatchGatewayResidueLocations)){
        Assert-HyperWatchStatePath $path
        if($null -ne (Get-HyperWatchGatewayResidueItem $path)){$path}
    })
    if($present.Count -eq 1 -and (Split-Path -Leaf $present[0]) -ceq 'gateway-inbox'){return $present[0]}
}
function Test-HyperWatchGatewayRemovalBegun {
    # The Host Helper writes the plan of a removal here before it deletes
    # anything, and moves it away last. What this gateway still has cannot be
    # preserved or opened. Its removal can only be finished.
    # The other folder is the same for a gateway whose installation never finished.
    $plans=@(Get-HyperWatchGatewayResidueLocations|Where-Object {(Split-Path -Leaf $_) -cin @('gateway-removal','gateway-initialized-rollback')})
    if($plans.Count -ne 2){throw 'GW_SETUP_GATEWAY_STATE_UNVERIFIABLE'}
    foreach($plan in $plans){Assert-HyperWatchStatePath $plan}
    return @($plans|Where-Object {$null -ne (Get-HyperWatchGatewayResidueItem $_)}).Count -ne 0
}
Export-ModuleMember -Function Assert-HyperWatchNoGatewayResidue,Test-HyperWatchGatewayResidue,Get-HyperWatchStagedGatewayInbox,Test-HyperWatchGatewayRemovalBegun
