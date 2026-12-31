# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Read package data without loading any executable from the package.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetup.psm1') -ErrorAction Stop

function Read-GatewaySelectionBytes([string]$Path,[int]$Maximum){
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -lt 1 -or $stream.Length -gt $Maximum){throw 'GW_SELECTION_BOUNDS'}
        $bytes=New-Object byte[] ([int]$stream.Length);$offset=0
        while($offset -lt $bytes.Length){$count=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($count -lt 1){throw 'GW_SELECTION_TRUNCATED'};$offset+=$count}
        if($stream.ReadByte() -ne -1){throw 'GW_SELECTION_CHANGED'}
        return ,$bytes
    }finally{$stream.Dispose()}
}
function Get-GatewaySelectionHash([byte[]]$Bytes){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Get-HyperWatchGatewayPackageSelectionData {
    param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Origin)
    $root=[IO.Path]::GetFullPath($PackageRoot)
    $raw=Read-GatewaySelectionBytes (Join-Path $root 'PACKAGE-MANIFEST.json') 1048576
    $manifest=[Text.UTF8Encoding]::new($false,$true).GetString($raw).TrimStart([char]0xfeff)|ConvertFrom-Json
    if($manifest.formatVersion -ne 1 -or $manifest.packageVersion -cne '1.3.9' -or $manifest.schemaVersion -ne 9 -or
        $manifest.sourceCommit -cnotmatch '\A[0-9a-f]{40}\z' -or $manifest.gatewayOwner.sourceTree -cnotmatch '\A[0-9a-f]{40}\z' -or
        $manifest.gatewayOwner.sourceCommit -cne $manifest.sourceCommit -or $manifest.privateNodeRuntime.path -cne 'runtime/node/node.exe' -or
        $manifest.gatewayOwner.path -cne 'runtime/service/HyperWatch.GatewayOwner.dll' -or $manifest.gatewayOwner.nativeQualified -ne $false -or $manifest.gatewayOwner.hostHelperIntegrated -ne $false){throw 'GW_SELECTION_PACKAGE_IDENTITY'}
    $pins=@(foreach($relative in @('runtime/node/node.exe','runtime/service/HyperWatch.GatewayOwner.dll','runtime/service/HyperWatch.GatewayBundleInspector.exe','runtime/service/HyperWatch.ServiceHost.exe','scripts/Test-HyperWatchGatewayBundle.mjs','src/gateway-bundle.mjs','src/gateway-linux-supervisor.py')){
        $entries=@($manifest.files|Where-Object path -ceq $relative)
        if($entries.Count -ne 1 -or $entries[0].sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or [long]$entries[0].bytes -lt 1){throw 'GW_SELECTION_PACKAGE_INVENTORY'}
        [pscustomobject]@{path=$relative;bytes=[long]$entries[0].bytes;sha256=[string]$entries[0].sha256}
    })
    if($manifest.privateNodeRuntime.sha256 -cne @($pins|Where-Object path -ceq 'runtime/node/node.exe')[0].sha256 -or
        $manifest.gatewayOwner.sha256 -cne @($pins|Where-Object path -ceq 'runtime/service/HyperWatch.GatewayOwner.dll')[0].sha256){throw 'GW_SELECTION_PACKAGE_IDENTITY'}
    $bundle=Join-Path $root 'gateway-bundle';$bundleRaw=Read-GatewaySelectionBytes (Join-Path $bundle 'MANAGED-GATEWAY-BUNDLE.json') 65536
    $data=[pscustomobject]@{root=$root;origin=$origin;packageHash=(Get-GatewaySelectionHash $raw);pins=$pins;commit=[string]$manifest.sourceCommit;tree=[string]$manifest.gatewayOwner.sourceTree;digest=(Get-GatewaySelectionHash $bundleRaw);bundle=$bundle;members=$null}
    $bundleManifest=[Text.UTF8Encoding]::new($false,$true).GetString($bundleRaw)|ConvertFrom-Json
    if($bundleManifest.sourceCommit -cne $data.commit -or $bundleManifest.sourceTree -cne $data.tree){throw 'GW_SELECTION_PACKAGE_IDENTITY'}
    $data.members=@([pscustomobject]@{path='MANAGED-GATEWAY-BUNDLE.json';bytes=$bundleRaw.Length;sha256=$data.digest})+@($bundleManifest.files)
    # Every bundle member must also belong to the package trust inventory.
    foreach($member in $data.members){
        if($member.path -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,100}\.(tar|py|json|txt)\z'){throw 'GW_SELECTION_PACKAGE_INVENTORY'}
        $entry=@($manifest.files|Where-Object path -ceq ('gateway-bundle/'+$member.path))
        if($entry.Count -ne 1 -or [long]$entry[0].bytes -ne [long]$member.bytes -or $entry[0].sha256 -cne $member.sha256){throw 'GW_SELECTION_PACKAGE_INVENTORY'}
    }
    return $data
}

# The copied package, the disk that Windows makes from it, and room to work.
function Get-HyperWatchGatewayReserveBytes($Members){
    $payload=[long]0
    foreach($member in $Members){$payload+=[long]$member.bytes}
    return 2*$payload+4GB
}

function New-HyperWatchPreparedGatewaySetupPlan {
    param([Parameter(Mandatory)][ValidateSet('Install','Modify')][string]$Action,[Parameter(Mandatory)]$Selection)
    $plan=Get-HyperWatchGatewaySetupPlan -Action $Action -GatewayMode LocalManagedWsl
    $plan.status='Prepared';$plan.installationAllowed=$true;$plan.execution='NativeManaged';$plan.blockers=@()
    $plan.diagnostic=[pscustomobject]@{status='Prepared';message='Gateway files are ready. Setup must still install and validate the native gateway runtime.';nextAction='Continue Setup. Any uncertain native result retains recovery state and blocks completion.';gatewayReady=$false;preparationStatus='VerifiedPackageBytes';restartRequired=$false;resumeAvailable=$false}
    $plan.ownership='Setup publishes only the verified package bundle and protected local selection. The authenticated native owner owns gateway effects.'
    $plan.resume='An incomplete gateway transaction requires explicit native reconciliation; no installation replay is authorized.'
    $plan.rollback='Gateway uncertainty retains the installation and journals; ordinary application rollback cannot remove managed gateway state.'
    $plan|Add-Member -NotePropertyName packageSelection -NotePropertyValue $Selection
    return $plan
}

function Get-HyperWatchSnapshotGatewaySetupPlan {
    param([Parameter(Mandatory)][ValidateSet('Install','Modify')][string]$Action,
        [Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Origin,
        [Parameter(Mandatory)][string]$ManifestSha256)
    # Setup supplies this pin only after validating the whole protected copy
    # against its embedded package allowlist. This function cannot issue a
    # native selection receipt or substitute for validation during installation.
    if($ManifestSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $Origin -ceq 'https://localhost'){throw 'GW_SELECTION_PACKAGE_IDENTITY'}
    $data=Get-HyperWatchGatewayPackageSelectionData -PackageRoot $PackageRoot -Origin $Origin
    if($data.digest -cne $ManifestSha256){throw 'GW_SELECTION_PACKAGE_CHANGED'}
    $actual=@(Get-ChildItem -LiteralPath $data.bundle -Force -ErrorAction Stop)
    if($actual.Count -ne $data.members.Count){throw 'GW_SELECTION_PACKAGE_INVENTORY'}
    foreach($member in $data.members){
        $file=@($actual|Where-Object Name -ceq $member.path)
        if($file.Count -ne 1 -or $file[0].PSIsContainer -or
            ($file[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file[0].Length -ne [long]$member.bytes){throw 'GW_SELECTION_PACKAGE_INVENTORY'}
    }
    $view=[pscustomobject]@{sourceCommit=$data.commit;sourceTree=$data.tree;bundleManifestSha256=$data.digest;publicOrigin=$data.origin;mode='LocalManagedWsl';nativeQualified=$false;installed=$false}
    New-HyperWatchPreparedGatewaySetupPlan -Action $Action -Selection $view
}

Export-ModuleMember -Function Get-HyperWatchGatewayReserveBytes,Read-GatewaySelectionBytes,Get-GatewaySelectionHash,Get-HyperWatchGatewayPackageSelectionData,New-HyperWatchPreparedGatewaySetupPlan,Get-HyperWatchSnapshotGatewaySetupPlan
